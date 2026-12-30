using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureVault.Api.Models.Requests;
using SecureVault.Api.Models.Responses;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Core.Security;
using SecureVault.Infrastructure.Data;
using SecureVault.Infrastructure.Services;

namespace SecureVault.Api.Controllers;

[ApiController]
[Route("api/v1/auth")]
public class AuthController : ControllerBase
{
    private const int LockoutThreshold = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    // Matches no password. Checked where there is no hash, so that the answer takes as long.
    // Salt must be 22 base64 chars (= 16 bytes); hash must be 43 base64 chars (= 32 bytes)
    // so the PHC string is syntactically valid and Argon2 runs the full computation.
    private const string DummyHash =
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private readonly AppDbContext _db;
    private readonly IEncryptionService _encryption;
    private readonly TokenService _tokens;
    private readonly MfaService _mfa;
    private readonly DirectoryAccountService _directoryAccounts;
    private readonly IAuditService _audit;
    private readonly IConfiguration _config;
    private readonly ILogger<AuthController> _logger;

    public AuthController(
        AppDbContext db,
        IEncryptionService encryption,
        TokenService tokens,
        MfaService mfa,
        DirectoryAccountService directoryAccounts,
        IAuditService audit,
        IConfiguration config,
        ILogger<AuthController> logger)
    {
        _db = db;
        _encryption = encryption;
        _tokens = tokens;
        _mfa = mfa;
        _directoryAccounts = directoryAccounts;
        _audit = audit;
        _config = config;
        _logger = logger;
    }

    [HttpPost("login")]
    [AllowAnonymous]
    public async Task<IActionResult> Login([FromBody] LoginRequest request, CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        // Constant-time: always load user (never short-circuit on missing username)
        var user = await _db.Users
            .Include(u => u.UserRoles)
            .FirstOrDefaultAsync(u => u.Username == request.Username, ct);

        // Generic failure message — never reveal which field failed
        const string failureMessage = "Invalid credentials.";
        var ldap = HttpContext.RequestServices.GetService<ILdapService>();

        // No such vault account: with directory sign-in, this may be someone's first visit
        if (user == null && ldap != null)
        {
            var entry = await ldap.AuthenticateAsync(request.Username, request.Password, ct);
            if (entry == null) await AuditUnknownUserAsync(ip, ct);
            else user = await _directoryAccounts.SignInAsync(entry, ip, ct);
            return user == null
                ? Unauthorized(new { error = failureMessage })
                : await CompleteLoginAsync(user, ip, ct);
        }

        if (user == null)
        {
            _encryption.VerifyPassword(request.Password, DummyHash);
            await AuditUnknownUserAsync(ip, ct);
            return Unauthorized(new { error = failureMessage });
        }

        // Check active status — same message as wrong password
        if (!user.IsActive)
        {
            _encryption.VerifyPassword(request.Password, user.PasswordHash ?? DummyHash);
            await _audit.LogAsync(AuditAction.AuthLoginFailed, user.Id, user.Username, ipAddress: ip);
            return Unauthorized(new { error = failureMessage });
        }

        // Check lockout — do NOT reveal lockout in response
        if (user.LockedUntil.HasValue && user.LockedUntil > DateTimeOffset.UtcNow)
        {
            _encryption.VerifyPassword(request.Password, user.PasswordHash ?? DummyHash);
            await _audit.LogAsync(AuditAction.AuthLoginFailed, user.Id, user.Username, ipAddress: ip);
            return Unauthorized(new { error = failureMessage });
        }

        // LDAP authentication
        if (user.IsLdapUser)
        {
            if (ldap == null)
            {
                // LDAP service is not configured — deny and count toward lockout
                await HandleFailedAttemptAsync(user, ip, ct);
                return Unauthorized(new { error = failureMessage });
            }

            var ldapResult = await ldap.AuthenticateAsync(request.Username, request.Password, ct);
            if (ldapResult == null)
            {
                await HandleFailedAttemptAsync(user, ip, ct);
                return Unauthorized(new { error = failureMessage });
            }

            // Links by directory ID, so this also refuses a reused username
            user = await _directoryAccounts.SignInAsync(ldapResult, ip, ct);
            if (user == null) return Unauthorized(new { error = failureMessage });
        }
        else
        {
            // Local Argon2id verification
            if (string.IsNullOrEmpty(user.PasswordHash) ||
                !_encryption.VerifyPassword(request.Password, user.PasswordHash))
            {
                await HandleFailedAttemptAsync(user, ip, ct);
                return Unauthorized(new { error = failureMessage });
            }
        }

        return await CompleteLoginAsync(user, ip, ct);
    }

    /// <summary>The password was right: asks for the second factor, or starts the session.</summary>
    private async Task<IActionResult> CompleteLoginAsync(Core.Entities.User user, string? ip, CancellationToken ct)
    {
        var roleIds = user.UserRoles.Select(ur => ur.RoleId).ToList();

        // MFA required
        if (user.MfaEnabled)
        {
            var mfaToken = _tokens.GenerateMfaChallengeToken(user.Id, user.Username, user.SecurityVersion);
            await _audit.LogAsync(AuditAction.AuthLogin, user.Id, user.Username, ipAddress: ip,
                detail: new Dictionary<string, object?> { ["mfa_required"] = true });
            return Ok(new LoginResponse(string.Empty, DateTimeOffset.UtcNow, MfaRequired: true, MfaToken: mfaToken));
        }

        user.FailedAttempts = 0;
        user.LockedUntil = null;
        user.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return await IssueTokensAsync(user, roleIds, ip, ct);
    }

    [HttpPost("mfa/verify")]
    [AllowAnonymous]
    public async Task<IActionResult> VerifyMfa([FromBody] MfaVerifyRequest request, CancellationToken ct)
    {
        var principal = _tokens.ValidateMfaChallengeToken(request.MfaToken);
        if (principal == null)
            return Unauthorized(new { error = "Invalid MFA challenge token." });

        var sub = principal.FindFirstValue(JwtRegisteredClaimNames.Sub);
        if (!Guid.TryParse(sub, out var userId))
            return Unauthorized(new { error = "Invalid MFA challenge token." });

        var user = await _db.Users
            .Include(u => u.UserRoles)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

        if (user == null || !user.IsActive || !user.MfaEnabled || user.MfaSecretEnc == null ||
            principal.FindFirstValue("security_version") != user.SecurityVersion.ToString())
            return Unauthorized(new { error = "Invalid MFA challenge token." });

        if (user.LockedUntil.HasValue && user.LockedUntil > DateTimeOffset.UtcNow)
        {
            await _audit.LogAsync(AuditAction.AuthLoginFailed, user.Id, user.Username,
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString());
            return Unauthorized(new { error = "Invalid MFA code." });
        }

        var recoveryHash = MfaService.HashRecoveryCode(request.Code);
        var accepted = recoveryHash != null
            ? await UseRecoveryCodeAsync(user, recoveryHash, ct)
            : await UseTotpCodeAsync(user, request.Code, ct);
        if (!accepted)
        {
            await HandleFailedAttemptAsync(user, HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
            return Unauthorized(new { error = "Invalid MFA code." });
        }

        user.FailedAttempts = 0;
        user.LockedUntil = null;
        user.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        var roleIds = user.UserRoles.Select(ur => ur.RoleId).ToList();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        return await IssueTokensAsync(user, roleIds, ip, ct);
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    public async Task<IActionResult> Refresh(CancellationToken ct)
    {
        var rawToken = Request.Cookies["refresh_token"];
        if (string.IsNullOrEmpty(rawToken))
            return Unauthorized(new { error = "No refresh token." });

        var user = await _tokens.ValidateRefreshTokenAsync(rawToken, ct);
        if (user == null)
            return Unauthorized(new { error = "Invalid or expired refresh token." });

        var roleIds = user.UserRoles.Select(ur => ur.RoleId).ToList();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        await _audit.LogAsync(AuditAction.AuthTokenRefresh, user.Id, user.Username, ipAddress: ip);
        return await IssueTokensAsync(user, roleIds, ip, ct);
    }

    [HttpPost("logout")]
    [Authorize]
    public async Task<IActionResult> Logout(CancellationToken ct)
    {
        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var username = User.FindFirstValue(ClaimTypes.Name);
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        var user = await _db.Users.SingleAsync(u => u.Id == userId, ct);
        user.SecurityVersion = Guid.NewGuid();
        await _db.SaveChangesAsync(ct);
        await _tokens.RevokeAllRefreshTokensAsync(userId, ct);

        Response.Cookies.Delete("refresh_token", new CookieOptions
        {
            Path = "/api/v1/auth/refresh",
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict
        });

        await _audit.LogAsync(AuditAction.AuthLogout, userId, username, ipAddress: ip);
        return Ok();
    }

    [HttpPost("mfa/setup")]
    [Authorize]
    public async Task<IActionResult> SetupMfa(CancellationToken ct)
    {
        if (User.FindFirstValue("purpose") != "access") return Forbid();
        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var user = await _db.Users.SingleAsync(u => u.Id == userId, ct);
        if (user.MfaEnabled) return Conflict(new { error = "MFA is already enabled." });
        var (encryptedSecret, uri) = _mfa.GenerateSetup(user.Username);
        user.MfaSecretEnc = encryptedSecret;
        user.MfaLastUsedStep = null;
        await _db.SaveChangesAsync(ct);
        return Ok(new { otpAuthUri = uri });
    }

    [HttpPost("mfa/enable")]
    [Authorize]
    public async Task<IActionResult> EnableMfa([FromBody] MfaCodeRequest request, CancellationToken ct)
    {
        if (User.FindFirstValue("purpose") != "access") return Forbid();
        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var user = await _db.Users.Include(u => u.UserRoles).SingleAsync(u => u.Id == userId, ct);
        if (user.MfaEnabled || user.MfaSecretEnc == null) return Conflict();
        if (user.LockedUntil > DateTimeOffset.UtcNow) return Unauthorized();
        if (!await UseTotpCodeAsync(user, request.Code, ct))
        {
            await HandleFailedAttemptAsync(user, HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
            return BadRequest(new { error = "Invalid MFA code." });
        }
        await using var transaction = await _db.Database.BeginTransactionAsync(ct);
        user.MfaEnabled = true;
        user.SecurityVersion = Guid.NewGuid();
        user.FailedAttempts = 0;
        user.LockedUntil = null;
        await _db.RefreshTokens.Where(t => t.UserId == userId && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true), ct);
        var recoveryCodes = await ReplaceRecoveryCodesAsync(userId, ct);
        await _audit.LogAsync(AuditAction.AuthMfaEnabled, userId, user.Username,
            ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(), cancellationToken: ct);
        await transaction.CommitAsync(ct);
        return await IssueTokensAsync(user, user.UserRoles.Select(r => r.RoleId).ToList(),
            HttpContext.Connection.RemoteIpAddress?.ToString(), ct, recoveryCodes);
    }

    [HttpGet("mfa/recovery-codes")]
    [Authorize]
    public async Task<IActionResult> CountRecoveryCodes(CancellationToken ct)
    {
        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        return Ok(new { remaining = await _db.MfaRecoveryCodes.CountAsync(c => c.UserId == userId, ct) });
    }

    /// <summary>Replaces all recovery codes. Needs a current authenticator code, not just a session.</summary>
    [HttpPost("mfa/recovery-codes")]
    [Authorize]
    public async Task<IActionResult> RegenerateRecoveryCodes([FromBody] MfaCodeRequest request, CancellationToken ct)
    {
        if (User.FindFirstValue("purpose") != "access") return Forbid();
        var user = await LoadCallerAsync(ct);
        if (!user.MfaEnabled || user.MfaSecretEnc == null) return Conflict(new { error = "MFA is not enabled." });
        if (user.LockedUntil > DateTimeOffset.UtcNow) return BadRequest(new { error = "Invalid MFA code." });
        if (!await UseTotpCodeAsync(user, request.Code, ct))
        {
            await HandleFailedAttemptAsync(user, HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
            return BadRequest(new { error = "Invalid MFA code." });
        }

        await using var transaction = await _db.Database.BeginTransactionAsync(ct);
        user.FailedAttempts = 0;
        var recoveryCodes = await ReplaceRecoveryCodesAsync(user.Id, ct);
        await _audit.LogAsync(AuditAction.AuthMfaRecoveryRegenerated, user.Id, user.Username,
            ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(), cancellationToken: ct);
        await transaction.CommitAsync(ct);
        return Ok(new { recoveryCodes });
    }

    /// <summary>
    /// Changes the caller's password and signs out their other sessions. Failures return 400,
    /// because the web client treats 401 as an expired session.
    /// </summary>
    [HttpPost("change-password")]
    [Authorize]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request, CancellationToken ct)
    {
        if (User.FindFirstValue("purpose") != "access") return Forbid();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var user = await LoadCallerAsync(ct);
        if (user.IsLdapUser)
            return BadRequest(new { error = "This account's password is managed by your directory." });

        const string wrongPassword = "Current password is incorrect.";
        if (user.LockedUntil > DateTimeOffset.UtcNow) return BadRequest(new { error = wrongPassword });
        if (string.IsNullOrEmpty(user.PasswordHash) ||
            !_encryption.VerifyPassword(request.CurrentPassword, user.PasswordHash))
        {
            await HandleFailedAttemptAsync(user, ip, ct);
            return BadRequest(new { error = wrongPassword });
        }
        if (PasswordPolicy.Validate(request.NewPassword) is { } policyError)
            return BadRequest(new { error = policyError });
        if (request.NewPassword == request.CurrentPassword)
            return BadRequest(new { error = "New password must be different from the current one." });

        await using var transaction = await _db.Database.BeginTransactionAsync(ct);
        user.PasswordHash = _encryption.HashPassword(request.NewPassword);
        user.MustChangePassword = false;
        user.SecurityVersion = Guid.NewGuid();
        user.FailedAttempts = 0;
        user.LockedUntil = null;
        user.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.RefreshTokens.Where(t => t.UserId == user.Id && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true), ct);
        await _audit.LogAsync(AuditAction.UserPasswordChanged, user.Id, user.Username, "User", user.Id, ip,
            cancellationToken: ct);
        await transaction.CommitAsync(ct);
        return await IssueTokensAsync(user, user.UserRoles.Select(r => r.RoleId).ToList(), ip, ct);
    }

    private Task<Core.Entities.User> LoadCallerAsync(CancellationToken ct)
    {
        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        return _db.Users.Include(u => u.UserRoles).SingleAsync(u => u.Id == userId, ct);
    }

    /// <summary>
    /// Accepts each TOTP code once. The conditional update makes that hold for
    /// simultaneous requests too (RFC 6238 section 5.2).
    /// </summary>
    private async Task<bool> UseTotpCodeAsync(Core.Entities.User user, string code, CancellationToken ct)
    {
        if (user.MfaSecretEnc == null || !_mfa.Verify(user.MfaSecretEnc, code, out var step)) return false;
        return await _db.Users
            .Where(u => u.Id == user.Id && (u.MfaLastUsedStep == null || u.MfaLastUsedStep < step))
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.MfaLastUsedStep, step), ct) == 1;
    }

    private async Task<bool> UseRecoveryCodeAsync(Core.Entities.User user, string codeHash, CancellationToken ct)
    {
        await using var transaction = await _db.Database.BeginTransactionAsync(ct);
        if (await _db.MfaRecoveryCodes.Where(c => c.UserId == user.Id && c.CodeHash == codeHash)
                .ExecuteDeleteAsync(ct) != 1)
            return false;

        var remaining = await _db.MfaRecoveryCodes.CountAsync(c => c.UserId == user.Id, ct);
        await _audit.LogAsync(AuditAction.AuthMfaRecoveryUsed, user.Id, user.Username,
            ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
            detail: new Dictionary<string, object?> { ["remaining"] = remaining }, cancellationToken: ct);
        await transaction.CommitAsync(ct);
        return true;
    }

    /// <summary>Adds new codes to the context; the caller's audit write saves them.</summary>
    private async Task<IReadOnlyList<string>> ReplaceRecoveryCodesAsync(Guid userId, CancellationToken ct)
    {
        await _db.MfaRecoveryCodes.Where(c => c.UserId == userId).ExecuteDeleteAsync(ct);
        var codes = MfaService.GenerateRecoveryCodes();
        _db.MfaRecoveryCodes.AddRange(codes.Select(code => new Core.Entities.MfaRecoveryCode
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            CodeHash = MfaService.HashRecoveryCode(code)!
        }));
        return codes;
    }

    private async Task HandleFailedAttemptAsync(
        Core.Entities.User user, string? ip, CancellationToken ct)
    {
        // The audit entry saves these too: a second save would make real usernames answer slower
        user.UpdatedAt = DateTimeOffset.UtcNow;
        user.FailedAttempts++;
        if (user.FailedAttempts >= LockoutThreshold)
        {
            user.LockedUntil = DateTimeOffset.UtcNow.Add(LockoutDuration);
            await _audit.LogAsync(AuditAction.AuthLockout, user.Id, user.Username, ipAddress: ip);
        }
        else
        {
            await _audit.LogAsync(AuditAction.AuthLoginFailed, user.Id, user.Username, ipAddress: ip);
        }
    }

    /// <summary>
    /// Leaves out the name that was typed: people sometimes type their password there, and the
    /// audit log cannot be edited.
    /// </summary>
    private Task AuditUnknownUserAsync(string? ip, CancellationToken ct) =>
        _audit.LogAsync(AuditAction.AuthLoginFailed, ipAddress: ip,
            detail: new Dictionary<string, object?> { ["reason"] = "unknown_username" }, cancellationToken: ct);

    private async Task<IActionResult> IssueTokensAsync(
        Core.Entities.User user, List<Guid> roleIds, string? ip, CancellationToken ct,
        IReadOnlyList<string>? recoveryCodes = null)
    {
        await _audit.LogAsync(AuditAction.AuthLogin, user.Id, user.Username, ipAddress: ip);

        var mustEnrollMfa = !user.MfaEnabled &&
            (user.RequireMfa || await _db.SystemStates.AnyAsync(s => s.RequireMfa, ct));
        var (accessToken, accessExpiresAt) = _tokens.GenerateAccessToken(user, roleIds, mustEnrollMfa);
        var (refreshToken, refreshExpiresAt) = await _tokens.GenerateRefreshTokenAsync(user.Id, ct, user.SecurityVersion);

        // HttpOnly cookie scoped to refresh endpoint only
        Response.Cookies.Append("refresh_token", refreshToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = "/api/v1/auth/refresh",
            Expires = refreshExpiresAt.UtcDateTime
        });


        return Ok(new LoginResponse(accessToken, accessExpiresAt, RecoveryCodes: recoveryCodes));
    }
}

public record MfaCodeRequest([System.ComponentModel.DataAnnotations.Required, System.ComponentModel.DataAnnotations.RegularExpression(@"^\d{6}$")] string Code);
