namespace SecureVault.Core.Entities;

public class SystemState
{
    public int Id { get; set; } = 1;
    public bool IsInitialized { get; set; }
    public bool RequireMfa { get; set; }
}
