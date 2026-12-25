using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Services;
using Xunit;

namespace SecureVault.Tests.Integration;

/// <summary>
/// Runs the directory client against a real Samba Active Directory domain
/// (see SambaDirectory/start-dc.sh for its users and groups).
/// </summary>
[Trait("Category", "Integration")]
public class LdapServiceTests : IAsyncLifetime
{
    private const string Password = "User-Passw0rd!";
    private readonly string _passwordFile = Path.GetTempFileName();
    private readonly string _caFile = Path.GetTempFileName();
    private IContainer _domain = null!;

    public async Task InitializeAsync()
    {
        var image = new ImageFromDockerfileBuilder()
            .WithDockerfileDirectory(Path.Combine(AppContext.BaseDirectory, "Integration", "SambaDirectory"))
            .Build();
        await image.CreateAsync();
        _domain = new ContainerBuilder()
            .WithImage(image)
            .WithPrivileged(true)  // Provisioning a domain needs extended file attributes
            .WithPortBinding(636, true)
            .WithPortBinding(389, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("directory ready"))
            .Build();
        await _domain.StartAsync();
        await File.WriteAllTextAsync(_passwordFile, Password + "\n");
        await File.WriteAllBytesAsync(_caFile, await _domain.ReadFileAsync("/tls/ca.pem"));

        // The server starts listening shortly after provisioning finishes
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await Create().GroupExistsAsync("Vault-Admins");
                return;
            }
            catch (DirectoryUnavailableException) when (attempt < 30)
            {
                await Task.Delay(1000);
            }
            catch (DirectoryUnavailableException ex)
            {
                var (output, errors) = await _domain.GetLogsAsync();
                var log = (output + errors).Split('\n').TakeLast(25);
                throw new InvalidOperationException("The test domain did not start:\n" + string.Join('\n', log), ex);
            }
        }
    }

    public async Task DisposeAsync()
    {
        await _domain.DisposeAsync();
        File.Delete(_passwordFile);
        File.Delete(_caFile);
    }

    [Fact]
    public async Task Directory_AuthenticatesUsersAndResolvesGroups()
    {
        var sut = Create();

        var alice = await sut.AuthenticateAsync("ALICE", Password);
        alice!.Username.Should().Be("alice");
        alice.Email.Should().Be("alice@vault.test");
        alice.Groups.Should().Equal("Vault-Admins");
        (await sut.FindAsync(alice.Id)).Should().BeEquivalentTo(alice);
        (await sut.AuthenticateAsync("bob", Password))!.Groups.Should().BeEquivalentTo("IT (Ops)", "Vault-Readers");
        (await sut.AuthenticateAsync("carol", Password))!.Groups.Should().BeEmpty();

        (await sut.AuthenticateAsync("alice", "wrong")).Should().BeNull();
        (await sut.AuthenticateAsync("alice", "")).Should().BeNull("an empty password is an anonymous bind");
        (await sut.AuthenticateAsync("dave", Password)).Should().BeNull("the account is disabled");
        (await sut.AuthenticateAsync("nobody", Password)).Should().BeNull();
        (await sut.AuthenticateAsync("ali*", Password)).Should().BeNull();
        (await sut.AuthenticateAsync("x)(sAMAccountName=alice", Password)).Should().BeNull();
        (await sut.FindAsync(Guid.NewGuid())).Should().BeNull();

        (await sut.GroupExistsAsync("it (ops)")).Should().BeTrue();
        (await sut.GroupExistsAsync("alice")).Should().BeFalse("it is a user");

        // Never sends a password to a server it cannot verify, or without encryption.
        foreach (var unsafeClient in new[]
                 {
                     Create(("CaCertificateFile", null)),
                     Create(("Host", "127.0.0.2")),  // Not in the certificate
                     Create(("Port", _domain.GetMappedPublicPort(389).ToString())),
                     Create(("BindDn", "nobody@vault.test"))
                 })
        {
            var act = () => unsafeClient.AuthenticateAsync("alice", Password);
            await act.Should().ThrowAsync<DirectoryUnavailableException>();
        }
    }

    private LdapService Create(params (string Key, string? Value)[] overrides)
    {
        var settings = new Dictionary<string, string?>
        {
            ["Auth:Ldap:Host"] = "127.0.0.1",  // "localhost" can mean IPv6, which Docker may not publish
            ["Auth:Ldap:Port"] = _domain.GetMappedPublicPort(636).ToString(),
            ["Auth:Ldap:BaseDn"] = "DC=vault,DC=test",
            ["Auth:Ldap:BindDn"] = "svc-vault@vault.test",
            ["Auth:Ldap:BindPasswordFile"] = _passwordFile,
            ["Auth:Ldap:CaCertificateFile"] = _caFile
        };
        foreach (var (key, value) in overrides) settings[$"Auth:Ldap:{key}"] = value;
        return new LdapService(
            new ConfigurationBuilder().AddInMemoryCollection(settings).Build(), NullLogger<LdapService>.Instance);
    }
}
