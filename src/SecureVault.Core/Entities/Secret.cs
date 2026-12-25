using SecureVault.Core.Enums;

namespace SecureVault.Core.Entities;

public class Secret
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? Username { get; set; }
    public string? Url { get; set; }

    /// <summary>
    /// Plaintext notes from older versions. Always null once NotesEncryptionJob has run.
    /// Read and write notes through SecretNotes, never directly.
    /// </summary>
    public string? LegacyNotes { get; set; }
    public byte[]? NotesEnc { get; set; }
    public byte[]? NotesDekEnc { get; set; }

    public SecretType Type { get; set; }
    public string TagsSerialized { get; set; } = string.Empty;
    public string[] Tags
    {
        get => string.IsNullOrEmpty(TagsSerialized)
            ? Array.Empty<string>()
            : TagsSerialized.Split('\u001f', StringSplitOptions.RemoveEmptyEntries);
        set => TagsSerialized = value == null || value.Length == 0
            ? string.Empty
            : string.Join('\u001f', value);
    }

    // Encrypted fields — always byte[], never string
    public byte[] ValueEnc { get; set; } = Array.Empty<byte>();
    public byte[] DekEnc { get; set; } = Array.Empty<byte>();
    public byte[] Nonce { get; set; } = Array.Empty<byte>();

    public Guid FolderId { get; set; }
    public Guid CreatedByUserId { get; set; }
    public Guid? UpdatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
    public DateTimeOffset? DeletedAt { get; set; }
    public DateTimeOffset? PurgeAfter { get; set; }

    public Folder Folder { get; set; } = null!;
    public User CreatedBy { get; set; } = null!;
    public ICollection<SecretVersion> Versions { get; set; } = new List<SecretVersion>();
    public ICollection<SecretAcl> SecretAcls { get; set; } = new List<SecretAcl>();
}
