using System.Data;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureVault.Api.Models.Requests;
using SecureVault.Api.Models.Responses;
using SecureVault.Core.Entities;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;

namespace SecureVault.Api.Controllers;

[ApiController]
[Route("api/v1/roles")]
[Authorize]
public class RolesController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly IAuditService _audit;

    public RolesController(AppDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    [HttpGet]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        var roles = await _db.Roles
            .AsNoTracking()
            .Select(r => new RoleResponse(
                r.Id, r.Name, r.Description,
                r.UserRoles.Count,
                r.CreatedAt))
            .ToListAsync(ct);

        return Ok(roles);
    }

    [HttpGet("{id:guid}")]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        var role = await _db.Roles
            .Include(r => r.UserRoles)
            .AsNoTracking()
            .FirstOrDefaultAsync(r => r.Id == id, ct);

        if (role == null) return NotFound();

        return Ok(new RoleResponse(role.Id, role.Name, role.Description, role.UserRoles.Count, role.CreatedAt));
    }

    [HttpPost]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> Create([FromBody] CreateRoleRequest request, CancellationToken ct)
    {
        var callerId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

        if (await _db.Roles.AnyAsync(r => r.Name == request.Name, ct))
            return Conflict(new { error = "A role with this name already exists." });

        var role = new Role
        {
            Id = Guid.NewGuid(),
            Name = request.Name,
            Description = request.Description,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.Roles.Add(role);

        await _audit.LogAsync(AuditAction.RoleCreated, callerId, User.FindFirstValue(ClaimTypes.Name),
            "Role", role.Id, HttpContext.Connection.RemoteIpAddress?.ToString());

        return CreatedAtAction(nameof(Get), new { id = role.Id },
            new RoleResponse(role.Id, role.Name, role.Description, 0, role.CreatedAt));
    }

    [HttpPut("{id:guid}")]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateRoleRequest request, CancellationToken ct)
    {
        var role = await _db.Roles.FindAsync([id], ct);
        if (role == null) return NotFound();
        if (request.Name != null && await _db.Roles.AnyAsync(r => r.Id != id && r.Name == request.Name, ct))
            return Conflict(new { error = "A role with this name already exists." });

        if (request.Name != null) role.Name = request.Name;
        if (request.Description != null) role.Description = request.Description;

        await _audit.LogAsync(AuditAction.RoleUpdated,
            Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!),
            User.FindFirstValue(ClaimTypes.Name), "Role", id,
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new RoleResponse(role.Id, role.Name, role.Description, 0, role.CreatedAt));
    }

    /// <summary>Users, secrets and folders that deleting this role would affect.</summary>
    [HttpGet("{id:guid}/impact")]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> GetImpact(Guid id, CancellationToken ct)
    {
        if (!await _db.Roles.AnyAsync(r => r.Id == id, ct)) return NotFound();

        var users = await _db.UserRoles.AsNoTracking()
            .Where(ur => ur.RoleId == id)
            .OrderBy(ur => ur.User.Username)
            .Select(ur => new RoleImpactUser(ur.UserId, ur.User.Username))
            .ToListAsync(ct);
        // Includes secrets in the trash: they can be restored
        var secrets = await _db.Secrets.IgnoreQueryFilters().AsNoTracking()
            .Where(s => s.SecretAcls.Any(a => a.RoleId == id))
            .OrderBy(s => s.Name)
            .Select(s => new RoleImpactSecret(
                s.Id, s.Name, s.DeletedAt != null, s.SecretAcls.All(a => a.RoleId == id)))
            .ToListAsync(ct);
        var folderCount = await _db.FolderAcls.CountAsync(a => a.RoleId == id, ct);

        var directoryGroups = await _db.DirectoryGroupMappings.Where(m => m.RoleId == id)
            .OrderBy(m => m.GroupName).Select(m => m.GroupName).ToListAsync(ct);

        return Ok(new RoleImpactResponse(users, secrets, folderCount, directoryGroups, !secrets.Any(s => s.OnlyRole)));
    }

    /// <summary>
    /// Deletes a role and its ACL entries. Refused while any secret is restricted to this role
    /// alone: dropping that last entry would open the secret to everyone with folder access.
    /// </summary>
    [HttpDelete("{id:guid}")]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        await using var transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var role = await _db.Roles.FindAsync([id], ct);
        if (role == null) return NotFound();

        var blocking = await _db.SecretAcls.CountAsync(a => a.RoleId == id &&
            !_db.SecretAcls.Any(other => other.SecretId == a.SecretId && other.RoleId != id), ct);
        if (blocking > 0)
            return Conflict(new { error = $"{blocking} secret(s) are restricted to this role only. " +
                "Change their permissions before deleting the role." });

        await _db.SecretAcls.Where(a => a.RoleId == id).ExecuteDeleteAsync(ct);
        await _db.FolderAcls.Where(a => a.RoleId == id).ExecuteDeleteAsync(ct);
        _db.Roles.Remove(role);

        await _audit.LogAsync(AuditAction.RoleDeleted,
            Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!),
            User.FindFirstValue(ClaimTypes.Name), "Role", id,
            HttpContext.Connection.RemoteIpAddress?.ToString());
        await transaction.CommitAsync(ct);

        return NoContent();
    }

    /// <summary>
    /// Removes this role from a secret's ACL. Removing the last entry lifts the restriction,
    /// so folder permissions apply to the secret again.
    /// </summary>
    [HttpDelete("{id:guid}/secret-acl/{secretId:guid}")]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> RemoveSecretAcl(Guid id, Guid secretId, CancellationToken ct)
    {
        var entry = await _db.SecretAcls.FindAsync([secretId, id], ct);
        if (entry == null) return NotFound();

        _db.SecretAcls.Remove(entry);
        await _audit.LogAsync(AuditAction.AclUpdated,
            Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!), User.FindFirstValue(ClaimTypes.Name),
            "Secret", secretId, HttpContext.Connection.RemoteIpAddress?.ToString(),
            new Dictionary<string, object?> { ["role_id"] = id, ["removed"] = true }, ct);
        return NoContent();
    }

    /// <summary>
    /// Grants a role permissions on one secret. The first entry restricts the secret:
    /// roles without an entry lose any access they had through its folder.
    /// </summary>
    [HttpPut("{id:guid}/secret-acl")]
    [Authorize(Policy = "SuperAdmin")]
    public async Task<IActionResult> SetSecretAcl(
        Guid id, [FromBody] SetSecretAclRequest request, CancellationToken ct)
    {
        if ((request.Permissions & ~SecretPermission.Full) != 0)
            return BadRequest(new { error = "Invalid permission mask." });

        if (!await _db.Roles.AnyAsync(r => r.Id == id, ct))
            return NotFound(new { error = "Role not found." });

        // Verify the secret exists
        if (!await _db.Secrets.AnyAsync(s => s.Id == request.SecretId, ct))
            return NotFound(new { error = "Secret not found." });

        var existing = await _db.SecretAcls
            .FirstOrDefaultAsync(sa => sa.SecretId == request.SecretId && sa.RoleId == id, ct);

        if (existing != null)
        {
            existing.Permissions = request.Permissions;
            existing.UpdatedAt = DateTimeOffset.UtcNow;
        }
        else
        {
            _db.SecretAcls.Add(new SecretAcl
            {
                SecretId = request.SecretId,
                RoleId = id,
                Permissions = request.Permissions,
                UpdatedAt = DateTimeOffset.UtcNow
            });
        }

        await _audit.LogAsync(AuditAction.AclUpdated,
            Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!), User.FindFirstValue(ClaimTypes.Name),
            "Secret", request.SecretId, HttpContext.Connection.RemoteIpAddress?.ToString(),
            new Dictionary<string, object?> { ["role_id"] = id, ["permissions"] = request.Permissions }, ct);
        return NoContent();
    }
}
