namespace SecureVault.Core.Entities;

public class User
{
    public Guid SecurityVersion { get; set; } = Guid.NewGuid();
    public Guid Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string? PasswordHash { get; set; }
    public bool IsActive { get; set; } = true;
    public bool IsSuperAdmin { get; set; }
    public bool IsLdapUser { get; set; }

    /// <summary>objectGUID of the linked directory account.</summary>
    public Guid? DirectoryId { get; set; }
    public int FailedAttempts { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public bool MfaEnabled { get; set; }
    public byte[]? MfaSecretEnc { get; set; }

    /// <summary>Time step of the last accepted TOTP code. Codes at or before it are refused.</summary>
    public long? MfaLastUsedStep { get; set; }

    /// <summary>Set by an administrator's password reset; cleared when the user picks a new one.</summary>
    public bool MustChangePassword { get; set; }

    /// <summary>This user must have MFA even when it is optional for everyone else.</summary>
    public bool RequireMfa { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }

    public ICollection<UserRole> UserRoles { get; set; } = new List<UserRole>();
    public ICollection<ApiToken> ApiTokens { get; set; } = new List<ApiToken>();
}
