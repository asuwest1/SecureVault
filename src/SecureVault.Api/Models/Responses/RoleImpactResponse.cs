namespace SecureVault.Api.Models.Responses;

/// <summary>What deleting a role would touch. Shown before deletion is confirmed.</summary>
public record RoleImpactResponse(
    IReadOnlyList<RoleImpactUser> Users,
    IReadOnlyList<RoleImpactSecret> Secrets,
    int FolderCount,
    IReadOnlyList<string> DirectoryGroups,
    bool CanDelete
);

public record RoleImpactUser(Guid Id, string Username);

/// <param name="OnlyRole">The secret is restricted to this role alone, which blocks deletion.</param>
public record RoleImpactSecret(Guid Id, string Name, bool IsDeleted, bool OnlyRole);
