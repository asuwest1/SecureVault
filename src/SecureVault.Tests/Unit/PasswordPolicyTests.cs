using FluentAssertions;
using SecureVault.Core.Security;
using Xunit;

namespace SecureVault.Tests.Unit;

public class PasswordPolicyTests
{
    [Theory]
    [InlineData("Valid-Password1", null)]
    [InlineData("Short-1a", "at least 12")]
    [InlineData("lowercase-only1", "uppercase")]
    [InlineData("UPPERCASE-ONLY1", "lowercase")]
    [InlineData("No-Digits-Here", "digit")]
    [InlineData("NoSpecialChar1", "special")]
    public void Validate_ReportsTheBrokenRule(string password, string? expected)
    {
        var error = PasswordPolicy.Validate(password);
        if (expected == null) error.Should().BeNull();
        else error.Should().Contain(expected);
    }

    [Fact]
    public void Validate_RejectsPasswordsTheLoginRequestCannotCarry() =>
        PasswordPolicy.Validate("Aa1-" + new string('x', 253)).Should().Contain("at most 256");

    [Fact]
    public void GenerateTemporary_MeetsThePolicy_AndIsRandom()
    {
        var passwords = Enumerable.Range(0, 50).Select(_ => PasswordPolicy.GenerateTemporary()).ToList();
        passwords.Should().OnlyHaveUniqueItems().And.OnlyContain(p => p.Length == 16 && PasswordPolicy.Validate(p) == null);
    }

    [Theory]
    [InlineData("Password123!")]
    [InlineData("P@ssw0rd1234")]
    [InlineData("pASSword@123")]  // Capitals elsewhere do not help
    public void LeakedPasswords_AreRefused(string password) =>
        PasswordPolicy.Validate(password).Should().Contain("leaked");
}
