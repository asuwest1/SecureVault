using System.ComponentModel.DataAnnotations;
using SecureVault.Core.Enums;

namespace SecureVault.Api.Models.Requests;

public record CreateRoleRequest(
    [Required, StringLength(100)] string Name,
    [StringLength(500)] string? Description = null
);

public record UpdateRoleRequest(
    [StringLength(100, MinimumLength = 1)] string? Name = null,
    [StringLength(500)] string? Description = null
);

public record SetSecretAclRequest(
    [Required] Guid SecretId,
    SecretPermission Permissions
);
