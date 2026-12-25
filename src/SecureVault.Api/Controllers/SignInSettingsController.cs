using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureVault.Core.Entities;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;

namespace SecureVault.Api.Controllers;

/// <summary>Vault-wide sign-in rules: mandatory MFA, and which directory groups get which roles.</summary>
[ApiController]
[Route("api/v1/settings/sign-in")]
[Authorize(Policy = "SuperAdmin")]
public class SignInSettingsController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly IAuditService _audit;

    public SignInSettingsController(AppDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken ct)
    {
        var mappings = await _db.DirectoryGroupMappings.AsNoTracking()
            .OrderBy(m => m.GroupName).ThenBy(m => m.Role.Name)
            .Select(m => new DirectoryGroupMappingResponse(m.Id, m.GroupName, m.RoleId, m.Role.Name))
            .ToListAsync(ct);
        return Ok(new SignInSettingsResponse(
            await _db.SystemStates.AnyAsync(s => s.RequireMfa, ct), Directory != null, mappings));
    }

    /// <summary>
    /// Applies to users without MFA from their next sign-in or session refresh, at most 15 minutes.
    /// </summary>
    [HttpPut]
    public async Task<IActionResult> Update([FromBody] UpdateSignInSettingsRequest request, CancellationToken ct)
    {
        var state = await _db.SystemStates.SingleAsync(ct);
        if (state.RequireMfa == request.RequireMfa) return NoContent();

        var callerId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        if (request.RequireMfa && !await _db.Users.AnyAsync(u => u.Id == callerId && u.MfaEnabled, ct))
            return Conflict(new { error = "Set up MFA on your own account first." });

        state.RequireMfa = request.RequireMfa;
        await LogAsync(AuditAction.SystemSignInPolicyUpdated, "SystemState", null,
            new() { ["require_mfa"] = request.RequireMfa }, ct);
        return NoContent();
    }

    [HttpPost("directory-groups")]
    public async Task<IActionResult> AddMapping([FromBody] AddDirectoryGroupRequest request, CancellationToken ct)
    {
        if (Directory == null) return Conflict(new { error = "Directory sign-in is not configured." });

        var groupName = request.GroupName.Trim();
        if (!await _db.Roles.AnyAsync(r => r.Id == request.RoleId, ct))
            return NotFound(new { error = "Role not found." });
        if (await _db.DirectoryGroupMappings.AnyAsync(m => m.GroupName == groupName && m.RoleId == request.RoleId, ct))
            return Conflict(new { error = "That group already has this role." });
        if (!await Directory.GroupExistsAsync(groupName, ct))
            return BadRequest(new { error = "No group with that name was found in the directory." });

        var mapping = new DirectoryGroupMapping { Id = Guid.NewGuid(), GroupName = groupName, RoleId = request.RoleId };
        _db.DirectoryGroupMappings.Add(mapping);
        await LogAsync(AuditAction.DirectoryGroupMapped, "DirectoryGroupMapping", mapping.Id,
            new() { ["group"] = groupName, ["role_id"] = request.RoleId }, ct);
        return Ok(new { mapping.Id });
    }

    /// <summary>Members lose the role at their next sign-in or directory sync, whichever comes first.</summary>
    [HttpDelete("directory-groups/{id:guid}")]
    public async Task<IActionResult> RemoveMapping(Guid id, CancellationToken ct)
    {
        var mapping = await _db.DirectoryGroupMappings.FindAsync([id], ct);
        if (mapping == null) return NotFound();

        _db.DirectoryGroupMappings.Remove(mapping);
        await LogAsync(AuditAction.DirectoryGroupUnmapped, "DirectoryGroupMapping", id,
            new() { ["group"] = mapping.GroupName, ["role_id"] = mapping.RoleId }, ct);
        return NoContent();
    }

    /// <summary>Null unless Auth:Mode is ldap.</summary>
    private ILdapService? Directory => HttpContext.RequestServices.GetService<ILdapService>();

    private Task LogAsync(AuditAction action, string targetType, Guid? targetId,
        Dictionary<string, object?> detail, CancellationToken ct) =>
        _audit.LogAsync(action, Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!),
            User.FindFirstValue(ClaimTypes.Name), targetType, targetId,
            HttpContext.Connection.RemoteIpAddress?.ToString(), detail, ct);
}

public record UpdateSignInSettingsRequest(bool RequireMfa);
public record AddDirectoryGroupRequest([Required, StringLength(256)] string GroupName, [Required] Guid RoleId);
public record SignInSettingsResponse(
    bool RequireMfa, bool DirectoryEnabled, IReadOnlyList<DirectoryGroupMappingResponse> DirectoryGroups);
public record DirectoryGroupMappingResponse(Guid Id, string GroupName, Guid RoleId, string RoleName);
