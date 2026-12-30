using System.Security.Cryptography;

namespace SecureVault.Core.Security;

/// <summary>Password rules for local accounts (PRD SR-PWD-02 and SR-PWD-03).</summary>
public static class PasswordPolicy
{
    public const int MinLength = 12;
    public const int MaxLength = 256;  // Same limit as the login request

    // No look-alike characters: temporary passwords are often read out or retyped
    private const string TemporaryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!#%+=?@";

    /// <summary>Returns the first rule the password breaks, or null if it is acceptable.</summary>
    public static string? Validate(string password)
    {
        if (password.Length < MinLength) return $"Password must be at least {MinLength} characters.";
        if (password.Length > MaxLength) return $"Password must be at most {MaxLength} characters.";
        if (!password.Any(char.IsUpper)) return "Password must contain at least one uppercase letter.";
        if (!password.Any(char.IsLower)) return "Password must contain at least one lowercase letter.";
        if (!password.Any(char.IsDigit)) return "Password must contain at least one digit.";
        if (password.All(char.IsLetterOrDigit)) return "Password must contain at least one special character.";
        if (BreachedPasswords.Contains(password)) return "This password is in lists of leaked passwords. Choose a different one.";
        return null;
    }

    public static string GenerateTemporary()
    {
        string password;
        do password = RandomNumberGenerator.GetString(TemporaryAlphabet, 16);
        while (Validate(password) != null);
        return password;
    }
}
