using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureVault.Api.Filters;
using SecureVault.Api.Models.Requests;
using SecureVault.Api.Models.Responses;
using SecureVault.Core.Entities;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;
using SecureVault.Infrastructure.Services;

namespace SecureVault.Api.Controllers;

[ApiController]
[Route("api/v1/secrets")]
[Authorize]
public class SecretsController : ControllerBase
{
    private const int MaxVersions = 20;
    private const int MaxPageSize = 200;

    private readonly AppDbContext _db;
    private readonly IEncryptionService _encryption;
    private readonly IPermissionService _permissions;
    private readonly IAuditService _audit;
    private readonly SecretNotes _notes;
    private readonly ILogger<SecretsController> _logger;

    public SecretsController(
        AppDbContext db,
        IEncryptionService encryption,
        IPermissionService permissions,
        IAuditService audit,
        SecretNotes notes,
        ILogger<SecretsController> logger)
    {
        _db = db;
        _encryption = encryption;
        _permissions = permissions;
        _audit = audit;
        _notes = notes;
        _logger = logger;
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] SearchSecretsRequest request, CancellationToken ct)
    {
        if (!TryValidateTags(request.Tags, out var tagError))
            return BadRequest(new { error = tagError });

        var (userId, roleIds, isSuperAdmin) = GetCallerInfo();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        IQueryable<Secret> query = _db.Secrets.AsNoTracking().Where(s => s.DeletedAt == null);

        if (!isSuperAdmin)
        {
            var accessibleIds = await _permissions.GetAccessibleSecretIdsAsync(
                userId, roleIds, false, cancellationToken: ct);
            query = query.Where(s => accessibleIds.Contains(s.Id));
        }

        if (request.Type.HasValue)
            query = query.Where(s => s.Type == request.Type.Value);

        if (request.FolderId.HasValue)
            query = query.Where(s => s.FolderId == request.FolderId.Value);

        if (request.Tags is { Length: > 0 })
        {
            foreach (var requestedTag in request.Tags.Where(t => !string.IsNullOrWhiteSpace(t)).Distinct())
            {
                var tag = requestedTag.Trim();
                var prefix = tag + '\u001f';
                var suffix = "\u001f" + tag;
                var middle = "\u001f" + tag + '\u001f';
                query = query.Where(s => s.TagsSerialized == tag ||
                    s.TagsSerialized.StartsWith(prefix) ||
                    s.TagsSerialized.EndsWith(suffix) ||
                    s.TagsSerialized.Contains(middle));
            }
        }

        // Last, so that notes are only decrypted on secrets the other filters let through
        if (!string.IsNullOrWhiteSpace(request.Query))
        {
            var idsByNotes = await FindByNotesAsync(query, request.Query, ct);
            query = query.Where(s => s.Name.Contains(request.Query) ||
                (s.Username != null && s.Username.Contains(request.Query)) ||
                idsByNotes.Contains(s.Id));
        }

        var page = Math.Max(request.Page, 1);
        var pageSize = Math.Clamp(request.PageSize, 1, MaxPageSize);

        var total = await query.CountAsync(ct);
        var rows = await query
            .OrderBy(s => s.Name)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(s => new
            {
                s.Id, s.Name, s.Type, s.FolderId, s.Username, s.Url,
                s.TagsSerialized, s.CreatedAt, s.UpdatedAt
            })
            .ToListAsync(ct);
        var items = rows.Select(s => new SecretSummaryResponse(
            s.Id, s.Name, s.Type, s.FolderId, s.Username, s.Url,
            DeserializeTags(s.TagsSerialized), s.CreatedAt, s.UpdatedAt)).ToList();

        return Ok(new PagedResponse<SecretSummaryResponse>(items, page, pageSize, total));
    }

    [HttpGet("{id:guid}")]
    [RequireSecretPermission(SecretPermission.View)]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        var secret = await _db.Secrets.AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == id && s.DeletedAt == null, ct);

        if (secret == null) return NotFound();

        var (userId, roleIds, isSuperAdmin) = GetCallerInfo();
        var permissions = await _permissions.GetSecretPermissionAsync(
            userId, roleIds, isSuperAdmin, id, cancellationToken: ct);

        // Never expose encrypted fields in metadata response
        return Ok(new SecretDetailResponse(
            secret.Id, secret.Name, secret.Type, secret.FolderId,
            secret.Username, secret.Url, _notes.Get(secret), secret.Tags,
            secret.CreatedByUserId, secret.CreatedAt, secret.UpdatedAt, permissions));
    }

    /// <summary>
    /// Most security-sensitive endpoint: decrypts and returns the secret value.
    /// Audit BEFORE returning. DEK zeroed in finally block.
    /// </summary>
    [HttpGet("{id:guid}/value")]
    [RequireSecretPermission(SecretPermission.View)]
    public async Task<IActionResult> GetValue(Guid id, CancellationToken ct)
    {
        var secret = await _db.Secrets.AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == id && s.DeletedAt == null, ct);

        if (secret == null) return NotFound();

        return await DecryptAsync(secret.ValueEnc, secret.DekEnc, secret.Nonce,
            AuditAction.SecretViewed, id,
            new Dictionary<string, object?> { ["secret_type"] = secret.Type.ToString() });
    }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateSecretRequest request, CancellationToken ct)
    {
        if (!TryValidateTags(request.Tags, out var tagError))
            return BadRequest(new { error = tagError });

        var (userId, roleIds, isSuperAdmin) = GetCallerInfo();
        var username = User.FindFirstValue(ClaimTypes.Name);
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        // Verify Add permission on target folder
        var folderPerm = await _permissions.GetFolderPermissionAsync(
            userId, roleIds, isSuperAdmin, request.FolderId, ct);

        if (folderPerm == null || !folderPerm.Value.HasFlag(SecretPermission.Add))
            return NotFound();  // 404, not 403 — prevents existence disclosure

        var folder = await _db.Folders.FindAsync([request.FolderId], ct);
        if (folder == null) return NotFound();

        // Encrypt value with fresh DEK
        var dek = _encryption.GenerateDek();
        var plaintext = Encoding.UTF8.GetBytes(request.Value);
        var (valueEncWithTag, nonce) = _encryption.Encrypt(plaintext, dek);
        var dekEnc = _encryption.WrapDek(dek);
        CryptographicOperations.ZeroMemory(plaintext);

        try
        {
            var secret = new Secret
            {
                Id = Guid.NewGuid(),
                Name = request.Name,
                Username = request.Username,
                Url = request.Url,
                Type = request.Type,
                Tags = request.Tags ?? Array.Empty<string>(),
                ValueEnc = valueEncWithTag,
                DekEnc = dekEnc,
                Nonce = nonce,
                FolderId = request.FolderId,
                CreatedByUserId = userId,
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow
            };

            _notes.Set(secret, request.Notes);
            _db.Secrets.Add(secret);

            await _audit.LogAsync(
                AuditAction.SecretCreated,
                actorUserId: userId,
                actorUsername: username,
                targetType: "Secret",
                targetId: secret.Id,
                ipAddress: ip,
                detail: new Dictionary<string, object?> { ["name"] = secret.Name, ["folder_id"] = request.FolderId });

            return CreatedAtAction(nameof(Get), new { id = secret.Id },
                new SecretDetailResponse(secret.Id, secret.Name, secret.Type, secret.FolderId,
                    secret.Username, secret.Url, _notes.Get(secret), secret.Tags,
                    secret.CreatedByUserId, secret.CreatedAt, secret.UpdatedAt));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    [HttpPut("{id:guid}")]
    [RequireSecretPermission(SecretPermission.Change)]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateSecretRequest request, CancellationToken ct)
    {
        if (!TryValidateTags(request.Tags, out var tagError))
            return BadRequest(new { error = tagError });

        var (userId, roleIds, isSuperAdmin) = GetCallerInfo();
        var username = User.FindFirstValue(ClaimTypes.Name);
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        var secret = await _db.Secrets
            .Include(s => s.Versions)
            .FirstOrDefaultAsync(s => s.Id == id && s.DeletedAt == null, ct);

        if (secret == null) return NotFound();

        // If the caller is moving the secret to a different folder, verify the
        // destination exists and the caller has Add permission there. Without
        // this check, a user with Change on a secret could relocate it into a
        // folder they otherwise have no write access to, or into a non-existent
        // folder id (which would surface as a DB FK violation).
        if (request.FolderId.HasValue && request.FolderId.Value != secret.FolderId)
        {
            var destination = await _db.Folders.FindAsync([request.FolderId.Value], ct);
            if (destination == null) return NotFound();

            var destPerm = await _permissions.GetFolderPermissionAsync(
                userId, roleIds, isSuperAdmin, request.FolderId.Value, ct);
            if (destPerm == null || !destPerm.Value.HasFlag(SecretPermission.Add))
                return NotFound();  // 404, not 403 — prevents folder existence disclosure
        }

        // Versions hold previous values, so metadata-only edits do not use one up
        if (request.Value != null) SnapshotCurrentValue(secret, userId);

        // Apply updates
        if (request.Name != null) secret.Name = request.Name;
        if (request.Username != null) secret.Username = request.Username;
        if (request.Url != null) secret.Url = request.Url;
        if (request.Notes != null) _notes.Set(secret, request.Notes);
        if (request.Type.HasValue) secret.Type = request.Type.Value;
        if (request.Tags != null) secret.Tags = request.Tags;
        if (request.FolderId.HasValue) secret.FolderId = request.FolderId.Value;

        if (request.Value != null)
        {
            var dek = _encryption.GenerateDek();
            var plaintextBytes = Encoding.UTF8.GetBytes(request.Value);
            try
            {
                var (valueEncWithTag, nonce) = _encryption.Encrypt(plaintextBytes, dek);
                secret.ValueEnc = valueEncWithTag;
                secret.Nonce = nonce;
                secret.DekEnc = _encryption.WrapDek(dek);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintextBytes);
                CryptographicOperations.ZeroMemory(dek);
            }
        }

        secret.UpdatedByUserId = userId;
        secret.UpdatedAt = DateTimeOffset.UtcNow;


        await _audit.LogAsync(
            AuditAction.SecretUpdated,
            actorUserId: userId,
            actorUsername: username,
            targetType: "Secret",
            targetId: id,
            ipAddress: ip);

        return Ok(new SecretDetailResponse(secret.Id, secret.Name, secret.Type, secret.FolderId,
            secret.Username, secret.Url, _notes.Get(secret), secret.Tags,
            secret.CreatedByUserId, secret.CreatedAt, secret.UpdatedAt));
    }

    [HttpDelete("{id:guid}")]
    [RequireSecretPermission(SecretPermission.Delete)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        var (userId, _, _) = GetCallerInfo();
        var username = User.FindFirstValue(ClaimTypes.Name);
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        var secret = await _db.Secrets.FirstOrDefaultAsync(s => s.Id == id && s.DeletedAt == null, ct);
        if (secret == null) return NotFound();

        // Soft delete with 30-day retention before purge
        secret.DeletedAt = DateTimeOffset.UtcNow;
        secret.PurgeAfter = DateTimeOffset.UtcNow.AddDays(30);

        await _audit.LogAsync(
            AuditAction.SecretDeleted,
            actorUserId: userId,
            actorUsername: username,
            targetType: "Secret",
            targetId: id,
            ipAddress: ip);

        return NoContent();
    }

    /// <summary>Lists soft-deleted secrets the caller could restore.</summary>
    [HttpGet("deleted")]
    public async Task<IActionResult> ListDeleted(
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50, CancellationToken ct = default)
    {
        var (userId, roleIds, isSuperAdmin) = GetCallerInfo();
        page = Math.Max(page, 1);
        pageSize = Math.Clamp(pageSize, 1, MaxPageSize);

        var query = _db.Secrets.IgnoreQueryFilters().AsNoTracking().Where(s => s.DeletedAt != null);
        if (!isSuperAdmin)
        {
            var restorableIds = await _permissions.GetAccessibleSecretIdsAsync(
                userId, roleIds, false, SecretPermission.Change, deleted: true, ct);
            query = query.Where(s => restorableIds.Contains(s.Id));
        }

        var total = await query.CountAsync(ct);
        var items = await query
            .OrderByDescending(s => s.DeletedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(s => new DeletedSecretResponse(
                s.Id, s.Name, s.Type, s.FolderId, s.DeletedAt!.Value, s.PurgeAfter))
            .ToListAsync(ct);

        return Ok(new PagedResponse<DeletedSecretResponse>(items, page, pageSize, total));
    }

    [HttpPost("{id:guid}/restore")]
    [RequireSecretPermission(SecretPermission.Change, IncludeDeleted = true)]
    public async Task<IActionResult> Restore(Guid id, CancellationToken ct)
    {
        var secret = await _db.Secrets.IgnoreQueryFilters()
            .FirstOrDefaultAsync(s => s.Id == id && s.DeletedAt != null, ct);
        if (secret == null) return NotFound();

        secret.DeletedAt = null;
        secret.PurgeAfter = null;

        await AuditSecretAsync(AuditAction.SecretRestored, id);
        return NoContent();
    }

    [HttpGet("{id:guid}/versions")]
    [RequireSecretPermission(SecretPermission.Change)]
    public async Task<IActionResult> GetVersions(Guid id, CancellationToken ct)
    {
        var exists = await _db.Secrets
            .AsNoTracking()
            .AnyAsync(s => s.Id == id && s.DeletedAt == null, ct);
        if (!exists) return NotFound();

        var versions = await _db.SecretVersions
            .AsNoTracking()
            .Where(v => v.SecretId == id)
            .OrderByDescending(v => v.VersionNumber)
            .Select(v => new SecretVersionResponse(
                v.Id, v.VersionNumber, v.Notes, v.CreatedByUserId, v.CreatedAt))
            .ToListAsync(ct);

        return Ok(versions);
    }

    /// <summary>Decrypts and returns a previous value. Audited like the current one.</summary>
    [HttpGet("{id:guid}/versions/{versionNumber:int}")]
    [RequireSecretPermission(SecretPermission.Change)]
    public async Task<IActionResult> GetVersionValue(Guid id, int versionNumber, CancellationToken ct)
    {
        var version = await _db.SecretVersions.AsNoTracking()
            .FirstOrDefaultAsync(v => v.SecretId == id && v.VersionNumber == versionNumber
                && _db.Secrets.Any(s => s.Id == id), ct);
        if (version == null) return NotFound();

        return await DecryptAsync(version.ValueEnc, version.DekEnc, version.Nonce,
            AuditAction.SecretVersionViewed, id,
            new Dictionary<string, object?> { ["version"] = versionNumber });
    }

    /// <summary>
    /// Makes a previous value current. The value being replaced becomes a version itself,
    /// so this can be undone.
    /// </summary>
    [HttpPost("{id:guid}/versions/{versionNumber:int}/restore")]
    [RequireSecretPermission(SecretPermission.Change)]
    public async Task<IActionResult> RestoreVersion(Guid id, int versionNumber, CancellationToken ct)
    {
        var secret = await _db.Secrets
            .Include(s => s.Versions)
            .FirstOrDefaultAsync(s => s.Id == id && s.DeletedAt == null, ct);
        var version = secret?.Versions.FirstOrDefault(v => v.VersionNumber == versionNumber);
        if (secret == null || version == null) return NotFound();

        var (userId, _, _) = GetCallerInfo();
        SnapshotCurrentValue(secret, userId);

        // Still encrypted under the version's own DEK; no need to decrypt it here
        secret.ValueEnc = version.ValueEnc;
        secret.DekEnc = version.DekEnc;
        secret.Nonce = version.Nonce;
        secret.UpdatedByUserId = userId;
        secret.UpdatedAt = DateTimeOffset.UtcNow;

        await AuditSecretAsync(AuditAction.SecretUpdated, id,
            new Dictionary<string, object?> { ["restored_version"] = versionNumber });
        return NoContent();
    }

    /// <summary>Lists the roles this secret is restricted to. Empty means folder permissions apply.</summary>
    [HttpGet("{id:guid}/acl")]
    [RequireSecretPermission(SecretPermission.Change)]
    public async Task<IActionResult> GetAcl(Guid id, CancellationToken ct)
    {
        if (!await _db.Secrets.AnyAsync(s => s.Id == id, ct)) return NotFound();

        return Ok(await _db.SecretAcls.AsNoTracking()
            .Where(a => a.SecretId == id)
            .OrderBy(a => a.Role.Name)
            .Select(a => new SecretAclResponse(a.RoleId, a.Role.Name, a.Permissions))
            .ToListAsync(ct));
    }

    /// <summary>
    /// Decrypts a value and audits the access BEFORE returning it.
    /// DEK and plaintext are zeroed in the finally block.
    /// </summary>
    private async Task<IActionResult> DecryptAsync(byte[] valueEnc, byte[] dekEnc, byte[] nonce,
        AuditAction action, Guid secretId, Dictionary<string, object?> detail)
    {
        var dek = _encryption.UnwrapDek(dekEnc);
        byte[]? plaintext = null;
        try
        {
            plaintext = _encryption.Decrypt(valueEnc, nonce, dek);
            await AuditSecretAsync(action, secretId, detail);
            return Ok(new SecretValueResponse(Encoding.UTF8.GetString(plaintext)));
        }
        finally
        {
            if (plaintext != null) CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    /// <summary>
    /// Notes are encrypted, so SQL Server cannot search them. Decrypts them in memory instead,
    /// one at a time, for the secrets the caller can already see.
    /// </summary>
    private async Task<List<Guid>> FindByNotesAsync(IQueryable<Secret> secrets, string text, CancellationToken ct)
    {
        var matches = new List<Guid>();
        var rows = secrets
            .Where(s => s.NotesEnc != null || s.LegacyNotes != null)
            .Select(s => new { s.Id, s.LegacyNotes, s.NotesEnc, s.NotesDekEnc })
            .AsAsyncEnumerable();
        await foreach (var row in rows.WithCancellation(ct))
        {
            try
            {
                if (_notes.Decrypt(row.LegacyNotes, row.NotesEnc, row.NotesDekEnc)
                        ?.Contains(text, StringComparison.OrdinalIgnoreCase) == true)
                    matches.Add(row.Id);
            }
            catch (CryptographicException ex)
            {
                // One damaged note must not break search for everything else
                _logger.LogError(ex, "Could not decrypt the notes of secret {SecretId}", row.Id);
            }
        }
        return matches;
    }

    /// <summary>Stores the current value as a version, dropping the oldest at the cap.</summary>
    private void SnapshotCurrentValue(Secret secret, Guid userId)
    {
        var next = secret.Versions.Select(v => v.VersionNumber).DefaultIfEmpty(0).Max() + 1;
        if (secret.Versions.Count >= MaxVersions)
            _db.SecretVersions.Remove(secret.Versions.OrderBy(v => v.VersionNumber).First());

        _db.SecretVersions.Add(new SecretVersion
        {
            Id = Guid.NewGuid(),
            SecretId = secret.Id,
            VersionNumber = next,
            ValueEnc = secret.ValueEnc,
            DekEnc = secret.DekEnc,
            Nonce = secret.Nonce,
            CreatedByUserId = userId,
            CreatedAt = DateTimeOffset.UtcNow
        });
    }

    private Task AuditSecretAsync(AuditAction action, Guid secretId, Dictionary<string, object?>? detail = null) =>
        _audit.LogAsync(action, GetCallerInfo().userId, User.FindFirstValue(ClaimTypes.Name),
            "Secret", secretId, HttpContext.Connection.RemoteIpAddress?.ToString(), detail);

    private (Guid userId, List<Guid> roleIds, bool isSuperAdmin) GetCallerInfo()
    {
        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var roleIds = User.FindAll("role_ids").Select(c => Guid.Parse(c.Value)).ToList();
        var isSuperAdmin = bool.Parse(User.FindFirstValue("is_super_admin") ?? "false");
        return (userId, roleIds, isSuperAdmin);
    }

    private static string[] DeserializeTags(string value) =>
        string.IsNullOrEmpty(value)
            ? Array.Empty<string>()
            : value.Split('\u001f', StringSplitOptions.RemoveEmptyEntries);

    private static bool TryValidateTags(string[]? tags, out string? error)
    {
        error = null;
        if (tags == null) return true;
        if (tags.Any(t => t.Contains('\u001f')))
        {
            error = "Tags may not contain the unit-separator character.";
            return false;
        }
        if (string.Join('\u001f', tags).Length > 2048)
        {
            error = "Combined tag length may not exceed 2048 characters.";
            return false;
        }
        return true;
    }
}
