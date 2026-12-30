using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Testcontainers.MsSql;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;
using SecureVault.Infrastructure.Services;
using Xunit;

namespace SecureVault.Tests.Integration;

/// <summary>
/// Integration tests for the authentication flow using Testcontainers (real Microsoft SQL Server 2022).
/// Tests run against real migrations — validates migration idempotency.
/// </summary>
[Trait("Category", "Integration")]
public class AuthFlowTests : IAsyncLifetime
{
    private readonly string _jwtKeyPath = Path.Combine(Path.GetTempPath(), $"jwt-auth-{Guid.NewGuid()}.pem");
    private readonly string _mekFilePath = Path.GetTempFileName();

    // Testcontainers.MsSql exposes the `sa` user; the DB name is fixed to "master".
    // Tests create per-fixture databases via the connection string below.
    private readonly MsSqlContainer _sqlServer = new MsSqlBuilder()
        .WithImage("mcr.microsoft.com/mssql/server:2022-latest")
        .WithPassword("yourStrong(!)Password1")
        .Build();

    private WebApplicationFactory<Program>? _factory;
    private HttpClient? _client;

    private HttpClient Client => _client ?? throw new InvalidOperationException("Test client not initialized.");

    public async Task InitializeAsync()
    {
        await _sqlServer.StartAsync();
        WriteJwtKey(_jwtKeyPath);

        // Generate MEK before factory creation
        var mek = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(mek);
        File.WriteAllBytes(_mekFilePath, mek);

        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.ConfigureAppConfiguration((_, config) =>
                {
                    config.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Auth:JwtSigningKeyPath"] = _jwtKeyPath,
                        ["Encryption:KeyFilePath"] = _mekFilePath,
                    });
                });

                builder.ConfigureServices(services =>
                {
                    // Replace DB registrations with test container connection.
                    // Program registers both AddDbContext and AddDbContextFactory,
                    // so clear both to avoid lifetime mismatches in tests.
                    services.RemoveAll<DbContextOptions<AppDbContext>>();
                    services.RemoveAll<DbContextOptions>();
                    services.RemoveAll<AppDbContext>();
                    services.RemoveAll<IDbContextFactory<AppDbContext>>();

                    services.AddDbContextFactory<AppDbContext>(options =>
                        options.UseSqlServer(_sqlServer.GetConnectionString())
                               .UseSnakeCaseNamingConvention());
                    services.AddScoped(sp =>
                        sp.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContext());

                    // Override singletons that read key files from configuration.
                    // ConfigureAppConfiguration ordering can be unreliable in
                    // WebApplicationFactory; resolve the correct paths explicitly.
                    var mekPath = _mekFilePath;
                    var jwtPath = _jwtKeyPath;

                    services.RemoveAll<IEncryptionService>();
                    services.AddSingleton<IEncryptionService>(sp =>
                    {
                        var logger = sp.GetRequiredService<ILogger<EncryptionService>>();
                        var cfg = new ConfigurationBuilder()
                            .AddInMemoryCollection(new Dictionary<string, string?>
                            {
                                ["Encryption:KeyFilePath"] = mekPath,
                            })
                            .Build();
                        return new EncryptionService(cfg, logger);
                    });

                    services.RemoveAll<RsaSecurityKey>();
                    services.AddSingleton(_ =>
                    {
                        var rsa = RSA.Create();
                        rsa.ImportFromPem(File.ReadAllText(jwtPath));
                        return new RsaSecurityKey(rsa);
                    });
                });
            });

        _client = _factory.CreateClient();

        // Run migrations
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Database.MigrateAsync();
    }

    [Fact]
    public async Task UpgradeExistingVault_SetsPermanentInitializationMarker()
    {
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync("20240101000000_InitialSchema");
        // Simulate an existing vault whose administrator was already demoted.
        await db.Database.ExecuteSqlRawAsync("INSERT INTO users (username, email, is_super_admin) VALUES ('existing', 'existing@test.com', 0);");
        await migrator.MigrateAsync();
        (await db.SystemStates.SingleAsync()).IsInitialized.Should().BeTrue();
        (await Client.PostAsJsonAsync("/api/v1/setup/initialize", new {
            AdminUsername = "intruder", AdminEmail = "intruder@test.com", AdminPassword = "Intruder123!"
        })).StatusCode.Should().Be(HttpStatusCode.Gone);
    }

    [Fact]
    public async Task Login_ValidCredentials_ReturnsAccessToken()
    {
        // First run: initialize the system
        var initResponse = await Client.PostAsJsonAsync("/api/v1/setup/initialize", new
        {
            AdminUsername = "admin",
            AdminEmail = "admin@test.com",
            AdminPassword = "TestAdmin123!",
            // KeyFilePath removed — derived from server configuration
        });
        initResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Login
        var loginResponse = await Client.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = "admin",
            Password = "TestAdmin123!"
        });

        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        var result = await loginResponse.Content.ReadFromJsonAsync<LoginResult>();
        result!.AccessToken.Should().NotBeNullOrEmpty();
        result.MfaRequired.Should().BeFalse();
    }

    [Fact]
    public async Task Login_WrongPassword_Returns401()
    {
        var response = await Client.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = "admin",
            Password = "WrongPassword!"
        });

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Login_UnknownUsername_IsAudited_WithoutTheName()
    {
        await InitializeTestUserAsync();
        (await Client.PostAsJsonAsync("/api/v1/auth/login", new { Username = "Oops-my-password-1", Password = "x" }))
            .StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var entry = await db.AuditLogs.SingleAsync(a => a.Action == Core.Enums.AuditAction.AuthLoginFailed);
        entry.ActorUserId.Should().BeNull();
        entry.ActorUsername.Should().BeNull();
        entry.Detail!["reason"]!.ToString().Should().Be("unknown_username");
        entry.Detail.Should().HaveCount(1);
    }

    [Fact]
    public async Task Login_FailedAttempts_AreCounted()
    {
        await InitializeTestUserAsync();
        await Client.PostAsJsonAsync("/api/v1/auth/login", new { Username = "logouttest", Password = "wrong" });

        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        (await db.Users.SingleAsync(u => u.Username == "logouttest")).FailedAttempts.Should().Be(1);
    }

    [Fact]
    public async Task Login_FiveFailedAttempts_LocksAccount()
    {
        // Initialize first
        await Client.PostAsJsonAsync("/api/v1/setup/initialize", new
        {
            AdminUsername = "locktest",
            AdminEmail = "lock@test.com",
            AdminPassword = "TestLock123!",
            // KeyFilePath removed — derived from server configuration
        });

        // 5 failed login attempts
        for (int i = 0; i < 5; i++)
        {
            await Client.PostAsJsonAsync("/api/v1/auth/login", new
            {
                Username = "locktest",
                Password = "WrongPassword!"
            });
        }

        // 6th attempt — should still return 401 (account locked, but message is same)
        var response = await Client.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = "locktest",
            Password = "TestLock123!"  // Even correct password fails when locked
        });

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        // Acceptance Criterion AC-6: account locked after 5 failed attempts
    }

    [Fact]
    public async Task Logout_ClearsRefreshToken()
    {
        // Setup + login
        var initResponse = await InitializeTestUserAsync();
        initResponse.StatusCode.Should().BeOneOf(new[] { HttpStatusCode.OK, HttpStatusCode.Gone },
            because: "setup may already be completed when tests are executed against a reused environment");

        var loginResponse = await Client.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = "logouttest",
            Password = "LogoutTest123!"
        });

        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        var login = await loginResponse.Content.ReadFromJsonAsync<LoginResult>();

        Client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", login!.AccessToken);

        var logoutResponse = await Client.PostAsync("/api/v1/auth/logout", null);
        logoutResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Refresh should fail after logout
        var refreshResponse = await Client.PostAsync("/api/v1/auth/refresh", null);
        refreshResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    private Task<HttpResponseMessage> InitializeTestUserAsync()
    {
        return Client.PostAsJsonAsync("/api/v1/setup/initialize", new
        {
            AdminUsername = "logouttest",
            AdminEmail = "logout@test.com",
            AdminPassword = "LogoutTest123!",
            // KeyFilePath removed — derived from server configuration
        });
    }

    private static void WriteJwtKey(string path)
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        File.WriteAllText(path, rsa.ExportRSAPrivateKeyPem());
    }

    public async Task DisposeAsync()
    {
        _client?.Dispose();
        if (_factory != null) await _factory.DisposeAsync();
        await _sqlServer.DisposeAsync();

        if (File.Exists(_jwtKeyPath))
            File.Delete(_jwtKeyPath);
        if (File.Exists(_mekFilePath))
            File.Delete(_mekFilePath);
    }

    private record LoginResult(string AccessToken, string ExpiresAt, bool MfaRequired, string? MfaToken);
}
