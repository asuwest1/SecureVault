namespace SecureVault.Core.Entities;

/// <summary>Gives members of a directory group a role, and with it permission to sign in.</summary>
public class DirectoryGroupMapping
{
    public Guid Id { get; set; }
    public string GroupName { get; set; } = string.Empty;
    public Guid RoleId { get; set; }

    public Role Role { get; set; } = null!;
}
