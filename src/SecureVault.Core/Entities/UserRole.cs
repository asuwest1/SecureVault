namespace SecureVault.Core.Entities;

public class UserRole
{
    public Guid UserId { get; set; }
    public Guid RoleId { get; set; }
    public DateTimeOffset AssignedAt { get; set; }

    /// <summary>Granted through a directory group, and removed when the user leaves it.</summary>
    public bool FromDirectory { get; set; }

    public User User { get; set; } = null!;
    public Role Role { get; set; } = null!;
}
