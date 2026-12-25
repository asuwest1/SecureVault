namespace SecureVault.Core.Entities;

/// <summary>An unused MFA recovery code. The row is deleted when the code is used.</summary>
public class MfaRecoveryCode
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string CodeHash { get; set; } = string.Empty;

    public User User { get; set; } = null!;
}
