using System.Security.Cryptography;
using System.Text;
using SecureVault.Core.Entities;
using SecureVault.Core.Interfaces;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// Encrypts secret notes. They have a key of their own rather than sharing the value's, so
/// changing or restoring a value can never make the notes unreadable.
/// </summary>
public class SecretNotes
{
    private const int NonceSize = 12;
    private readonly IEncryptionService _encryption;

    public SecretNotes(IEncryptionService encryption) => _encryption = encryption;

    public void Set(Secret secret, string? notes)
    {
        (secret.NotesEnc, secret.NotesDekEnc) = Encrypt(notes);
        secret.LegacyNotes = null;
    }

    public string? Get(Secret secret) => Decrypt(secret.LegacyNotes, secret.NotesEnc, secret.NotesDekEnc);

    /// <summary>
    /// Plaintext wins if there is any: it only exists on rows not converted yet, or edited by
    /// an older version of the application after they were.
    /// </summary>
    public string? Decrypt(string? legacyNotes, byte[]? notesEnc, byte[]? notesDekEnc)
    {
        if (!string.IsNullOrEmpty(legacyNotes)) return legacyNotes;
        if (notesEnc == null || notesDekEnc == null) return null;

        var dek = _encryption.UnwrapDek(notesDekEnc);
        byte[]? plaintext = null;
        try
        {
            plaintext = _encryption.Decrypt(notesEnc[NonceSize..], notesEnc[..NonceSize], dek);
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            if (plaintext != null) CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    /// <summary>Returns (nonce ∥ ciphertext ∥ tag, wrapped key), or nulls for empty notes.</summary>
    public (byte[]? NotesEnc, byte[]? NotesDekEnc) Encrypt(string? notes)
    {
        if (string.IsNullOrEmpty(notes)) return (null, null);

        var dek = _encryption.GenerateDek();
        var plaintext = Encoding.UTF8.GetBytes(notes);
        try
        {
            var (ciphertext, nonce) = _encryption.Encrypt(plaintext, dek);
            return ([.. nonce, .. ciphertext], _encryption.WrapDek(dek));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(dek);
        }
    }
}
