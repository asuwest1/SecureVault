using System.Security.Cryptography;
using System.Text;
using OtpNet;
using SecureVault.Core.Interfaces;

namespace SecureVault.Infrastructure.Services;

public class MfaService
{
    private const string Issuer = "SecureVault";
    private const int RecoveryCodeCount = 10;
    private readonly IEncryptionService _encryption;

    public MfaService(IEncryptionService encryption)
    {
        _encryption = encryption;
    }

    /// <summary>Generates a new TOTP secret, encrypts it, and returns the setup URI.</summary>
    public (byte[] encryptedSecret, string otpAuthUri) GenerateSetup(string username)
    {
        var secret = KeyGeneration.GenerateRandomKey(20);  // 160-bit TOTP key
        var encryptedSecret = _encryption.EncryptWithMek(secret);

        var base32Secret = Base32Encoding.ToString(secret);
        var uri = $"otpauth://totp/{Uri.EscapeDataString(Issuer)}:{Uri.EscapeDataString(username)}" +
                  $"?secret={base32Secret}&issuer={Uri.EscapeDataString(Issuer)}&algorithm=SHA1&digits=6&period=30";

        // Zero the plaintext secret
        ClearSensitiveBuffer(secret);

        return (encryptedSecret, uri);
    }

    /// <summary>Creates ten single-use recovery codes of 64 random bits, e.g. "4F1C-09AB-77E2-D03B".</summary>
    public static IReadOnlyList<string> GenerateRecoveryCodes() =>
        Enumerable.Range(0, RecoveryCodeCount).Select(_ =>
            string.Join('-', Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).Chunk(4).Select(c => new string(c))))
        .ToList();

    /// <summary>
    /// Hashes a recovery code, ignoring case, spaces and dashes. Returns null if the input
    /// is not shaped like one. A fast hash is enough: the codes are random, not chosen.
    /// </summary>
    public static string? HashRecoveryCode(string code)
    {
        var normalized = code.Replace("-", "").Replace(" ", "").ToUpperInvariant();
        return normalized.Length == 16 && normalized.All(char.IsAsciiHexDigit)
            ? Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))
            : null;
    }

    /// <summary>
    /// Verifies a TOTP code against the encrypted secret. <paramref name="timeStep"/> identifies
    /// the code's 30-second window, so callers can refuse a code that was already used.
    /// </summary>
    public bool Verify(byte[] encryptedSecret, string code, out long timeStep)
    {
        timeStep = 0;
        if (string.IsNullOrWhiteSpace(code) || code.Length != 6) return false;

        byte[]? secret = null;
        try
        {
            secret = _encryption.DecryptWithMek(encryptedSecret);
            var totp = new Totp(secret, step: 30, totpSize: 6);

            // Allow ±1 step (30-second window) for clock skew
            return totp.VerifyTotp(code, out timeStep, new VerificationWindow(previous: 1, future: 1));
        }
        finally
        {
            if (secret != null)
                ClearSensitiveBuffer(secret);
        }
    }

    private static void ClearSensitiveBuffer(byte[] buffer)
    {
#if NET8_0_OR_GREATER
        CryptographicOperations.ZeroMemory(buffer);
#else
        Array.Clear(buffer, 0, buffer.Length);
#endif
    }
}
