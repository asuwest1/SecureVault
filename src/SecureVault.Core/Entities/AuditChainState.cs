namespace SecureVault.Core.Entities;

/// <summary>
/// The single row that makes the audit log tamper-evident. Each audit entry's hash covers the one
/// before it, starting after the anchor and ending at the head. Both ends are signed.
/// </summary>
public class AuditChainState
{
    public int Id { get; set; } = 1;

    /// <summary>The signing key, wrapped by the master key. SQL Server never sees it in the clear.</summary>
    public byte[] KeyEnc { get; set; } = [];

    /// <summary>The last entry not covered: normally the newest one removed by retention.</summary>
    public long AnchorId { get; set; }
    public byte[] AnchorHash { get; set; } = [];
    public byte[] AnchorMac { get; set; } = [];

    public long HeadId { get; set; }
    public byte[] HeadHash { get; set; } = [];
    public byte[] HeadMac { get; set; } = [];
}
