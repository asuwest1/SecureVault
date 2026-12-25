using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Entities;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// Links directory accounts to vault accounts and keeps their roles in step with group
/// membership. Only roles that came from the directory are changed; roles an administrator
/// assigned by hand are left alone.
/// </summary>
public class DirectoryAccountService
{
    private readonly AppDbContext _db;
    private readonly IAuditService _audit;
    private readonly ILogger<DirectoryAccountService> _logger;

    public DirectoryAccountService(AppDbContext db, IAuditService audit, ILogger<DirectoryAccountService> logger)
    {
        _db = db;
        _audit = audit;
        _logger = logger;
    }

    /// <summary>
    /// Returns the vault account for a user whose directory password was just verified, creating
    /// it on first sign-in. Returns null if they may not sign in: no mapped group, a deactivated
    /// or locked vault account, or a username that belongs to someone else.
    /// </summary>
    public async Task<User?> SignInAsync(DirectoryUser entry, string? ipAddress, CancellationToken ct)
    {
        var user = await _db.Users.Include(u => u.UserRoles)
            .FirstOrDefaultAsync(u => u.DirectoryId == entry.Id, ct);
        if (user == null)
        {
            var sameName = await _db.Users.Include(u => u.UserRoles)
                .FirstOrDefaultAsync(u => u.Username == entry.Username, ct);
            // A local account, or a directory account whose name was reused for a new person,
            // must never be taken over by whoever holds the name now
            if (sameName is { IsLdapUser: false } or { DirectoryId: not null })
                return await RefuseAsync(sameName, "username_belongs_to_another_account", ipAddress, ct);
            user = sameName;
        }

        if (user != null && (!user.IsActive || user.LockedUntil > DateTimeOffset.UtcNow))
            return await RefuseAsync(user, "account_inactive_or_locked", ipAddress, ct);

        var roleIds = await MappedRoleIdsAsync(entry, ct);
        if (roleIds.Count == 0)
        {
            if (user != null) SyncRoles(user, roleIds);
            return await RefuseAsync(user, "no_mapped_group", ipAddress, ct, entry.Username);
        }

        var isNew = user == null;
        if (user == null)
        {
            user = new User
            {
                Id = Guid.NewGuid(),
                Username = entry.Username,
                Email = $"{entry.Id}@directory.invalid",
                IsLdapUser = true,
                CreatedAt = DateTimeOffset.UtcNow
            };
            _db.Users.Add(user);
        }
        user.DirectoryId = entry.Id;
        user.UpdatedAt = DateTimeOffset.UtcNow;
        await UpdateNamesAsync(user, entry, ct);
        SyncRoles(user, roleIds);

        if (isNew)
            await _audit.LogAsync(AuditAction.UserCreated, user.Id, user.Username, "User", user.Id, ipAddress,
                new Dictionary<string, object?> { ["source"] = "directory" }, ct);
        else
            await _db.SaveChangesAsync(ct);
        return user;
    }

    /// <summary>
    /// Re-checks every directory account that could still get in without a new sign-in. Updates
    /// roles, and ends the sessions and API tokens of anyone who was disabled, deleted or
    /// removed from the mapped groups.
    /// </summary>
    public async Task SyncAllAsync(ILdapService directory, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var users = await _db.Users.Include(u => u.UserRoles)
            .Where(u => u.IsLdapUser && u.IsActive && u.DirectoryId != null &&
                (u.UserRoles.Any(r => r.FromDirectory) ||
                 u.ApiTokens.Any(t => !t.IsRevoked && (t.ExpiresAt == null || t.ExpiresAt > now)) ||
                 _db.RefreshTokens.Any(t => t.UserId == u.Id && !t.IsRevoked && t.ExpiresAt > now)))
            .ToListAsync(ct);

        // Look everyone up before changing anything: an outage part-way through must not matter
        var entries = new Dictionary<Guid, DirectoryUser?>();
        foreach (var user in users)
            entries[user.Id] = await directory.FindAsync(user.DirectoryId!.Value, ct);

        if (users.Count > 1 && entries.Values.All(e => e == null))
        {
            _logger.LogError(
                "Directory sync found none of {Count} known users. This looks like a wrong Auth:Ldap:BaseDn " +
                "or missing read permissions, so no access was removed.", users.Count);
            return;
        }

        foreach (var user in users)
        {
            var entry = entries[user.Id];
            var roleIds = entry == null ? [] : await MappedRoleIdsAsync(entry, ct);
            var changed = SyncRoles(user, roleIds);
            if (roleIds.Count == 0)
                await EndAccessAsync(user, entry == null ? "not_found_or_disabled" : "no_mapped_group", ct);
            else if (changed)
                await _db.SaveChangesAsync(ct);  // Access tokens with the old roles stop working at once
        }
    }

    private async Task EndAccessAsync(User user, string reason, CancellationToken ct)
    {
        await using var transaction = await _db.Database.BeginTransactionAsync(ct);
        user.SecurityVersion = Guid.NewGuid();
        await _db.RefreshTokens.Where(t => t.UserId == user.Id && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true), ct);
        await _db.ApiTokens.Where(t => t.UserId == user.Id && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true), ct);
        await _audit.LogAsync(AuditAction.UserDirectoryAccessRemoved, actorUsername: "directory-sync",
            targetType: "User", targetId: user.Id,
            detail: new Dictionary<string, object?> { ["username"] = user.Username, ["reason"] = reason },
            cancellationToken: ct);
        await transaction.CommitAsync(ct);
    }

    private async Task<List<Guid>> MappedRoleIdsAsync(DirectoryUser entry, CancellationToken ct)
    {
        var groups = entry.Groups.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var mappings = await _db.DirectoryGroupMappings.AsNoTracking().ToListAsync(ct);
        return mappings.Where(m => groups.Contains(m.GroupName)).Select(m => m.RoleId).Distinct().ToList();
    }

    /// <summary>Returns true if any role was added or removed.</summary>
    private static bool SyncRoles(User user, IReadOnlyCollection<Guid> roleIds)
    {
        var stale = user.UserRoles.Where(r => r.FromDirectory && !roleIds.Contains(r.RoleId)).ToList();
        foreach (var role in stale) user.UserRoles.Remove(role);

        var missing = roleIds.Except(user.UserRoles.Select(r => r.RoleId)).ToList();
        foreach (var roleId in missing)
            user.UserRoles.Add(new UserRole
            {
                UserId = user.Id,
                RoleId = roleId,
                FromDirectory = true,
                AssignedAt = DateTimeOffset.UtcNow
            });
        return stale.Count + missing.Count > 0;
    }

    /// <summary>Follows renames and email changes, unless another vault account already has the value.</summary>
    private async Task UpdateNamesAsync(User user, DirectoryUser entry, CancellationToken ct)
    {
        if (!string.Equals(user.Username, entry.Username, StringComparison.Ordinal) &&
            !await _db.Users.AnyAsync(u => u.Id != user.Id && u.Username == entry.Username, ct))
            user.Username = entry.Username;

        if (!string.IsNullOrWhiteSpace(entry.Email) && entry.Email.Length <= 254 && user.Email != entry.Email &&
            !await _db.Users.AnyAsync(u => u.Id != user.Id && u.Email == entry.Email, ct))
            user.Email = entry.Email;
    }

    private async Task<User?> RefuseAsync(
        User? user, string reason, string? ipAddress, CancellationToken ct, string? username = null)
    {
        await _audit.LogAsync(AuditAction.AuthLoginFailed, user?.Id, user?.Username ?? username, ipAddress: ipAddress,
            detail: new Dictionary<string, object?> { ["reason"] = reason }, cancellationToken: ct);
        return null;
    }
}
