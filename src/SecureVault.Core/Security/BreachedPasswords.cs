using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace SecureVault.Core.Security;

/// <summary>
/// Common leaked passwords (PRD SR-PWD-03), checked without contacting anyone. The list holds
/// only those that meet the other password rules, ignoring upper and lower case, and only as
/// the first 64 bits of their SHA-256. scripts/update-breached-passwords.ps1 makes it.
/// </summary>
public static class BreachedPasswords
{
    private static readonly Lazy<HashSet<ulong>> Hashes = new(Load);

    public static bool Contains(string password)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(password.ToLowerInvariant()));
        return Hashes.Value.Contains(BinaryPrimitives.ReadUInt64BigEndian(hash));
    }

    private static HashSet<ulong> Load()
    {
        using var stream = typeof(BreachedPasswords).Assembly.GetManifestResourceStream("breached-passwords.txt")
            ?? throw new InvalidOperationException("The list of leaked passwords is missing.");
        using var reader = new StreamReader(stream);
        var hashes = new HashSet<ulong>();
        while (reader.ReadLine() is { } line)
            if (line.Length > 0 && line[0] != '#') hashes.Add(ulong.Parse(line, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        return hashes;
    }
}
