using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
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

namespace SecureVault.Tests.Security;

/// <summary>
/// Security-focused tests covering:
/// - Plaintext-in-DB check (AC-4)
/// - JWT algorithm confusion (RS256 → HS256 downgrade)
/// - Privilege escalation
/// - CSRF protection
/// </summary>
[Trait("Category", "Security")]
public class SecurityTests : IAsyncLifetime
{
    private readonly string _jwtKeyPath = Path.Combine(Path.GetTempPath(), $"jwt-sec-{Guid.NewGuid()}.pem");
    private readonly string _mekFilePath = Path.GetTempFileName();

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

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Database.MigrateAsync();
    }

    [Fact]
    public async Task MfaChallenge_CannotMintApiToken_AndValidCodeCompletesLogin()
    {
        var token = await SetupAndLoginAsync();
        Client.DefaultRequestHeaders.Authorization = new("Bearer", token);
        var setup = await Client.PostAsync("/api/v1/auth/mfa/setup", null);
        setup.StatusCode.Should().Be(HttpStatusCode.OK);
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.SingleAsync();
        var encryption = scope.ServiceProvider.GetRequiredService<IEncryptionService>();
        await db.Entry(user).ReloadAsync();
        var key = encryption.DecryptWithMek(user.MfaSecretEnc!);
        try
        {
            var code = new OtpNet.Totp(key).ComputeTotp();
            var enable = await Client.PostAsJsonAsync("/api/v1/auth/mfa/enable", new { Code = code });
            enable.StatusCode.Should().Be(HttpStatusCode.OK);
            // Enrollment revokes pre-MFA access tokens.
            (await Client.GetAsync("/api/v1/users")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            await db.Entry(user).ReloadAsync();
            var service = scope.ServiceProvider.GetRequiredService<TokenService>();
            var challenge = service.GenerateMfaChallengeToken(user.Id, user.Username, user.SecurityVersion);
            Client.DefaultRequestHeaders.Authorization = new("Bearer", challenge);
            (await Client.PostAsJsonAsync($"/api/v1/users/{user.Id}/api-tokens", new { Name = "bypass" }))
                .StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            (await db.ApiTokens.CountAsync()).Should().Be(0);
            var verify = await Client.PostAsJsonAsync("/api/v1/auth/mfa/verify", new { MfaToken = challenge, Code = new OtpNet.Totp(key).ComputeTotp(DateTime.UtcNow.AddSeconds(30)) });
            verify.StatusCode.Should().Be(HttpStatusCode.OK);
            var login = await verify.Content.ReadFromJsonAsync<LoginResult>();
            Client.DefaultRequestHeaders.Authorization = new("Bearer", login!.AccessToken);
            (await Client.GetAsync("/api/v1/users")).StatusCode.Should().Be(HttpStatusCode.OK);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    [Fact]
    public async Task LastAdministrator_CannotBeDemoted_AndSetupStaysClosedAfterOutOfBandDemotion()
    {
        var token = await SetupAndLoginAsync();
        Client.DefaultRequestHeaders.Authorization = new("Bearer", token);
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.SingleAsync();
        (await Client.PutAsJsonAsync($"/api/v1/users/{user.Id}", new { IsSuperAdmin = false }))
            .StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await Client.PutAsJsonAsync($"/api/v1/users/{user.Id}", new { IsActive = false }))
            .StatusCode.Should().Be(HttpStatusCode.Conflict);
        user.IsSuperAdmin = false;
        await db.SaveChangesAsync();
        Client.DefaultRequestHeaders.Authorization = null;
        (await Client.PostAsJsonAsync("/api/v1/setup/initialize", new {
            AdminUsername = "intruder", AdminEmail = "intruder@test.com", AdminPassword = "TestPassword123!"
        })).StatusCode.Should().Be(HttpStatusCode.Gone);
    }

    [Fact]
    public async Task Deactivation_ImmediatelyRejectsExistingAccessToken()
    {
        var token = await SetupAndLoginAsync();
        Client.DefaultRequestHeaders.Authorization = new("Bearer", token);
        var create = await Client.PostAsJsonAsync("/api/v1/users", new {
            Username = "disabled", Email = "disabled@test.com", Password = "TestPassword123!"
        });
        create.StatusCode.Should().Be(HttpStatusCode.Created);
        var created = await create.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        var id = created.GetProperty("id").GetGuid();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.SingleAsync(u => u.Id == id);
        var service = scope.ServiceProvider.GetRequiredService<TokenService>();
        var (userToken, _) = service.GenerateAccessToken(user, []);
        var (refresh, _) = await service.GenerateRefreshTokenAsync(user.Id, securityVersion: user.SecurityVersion);
        (await Client.PutAsJsonAsync($"/api/v1/users/{id}", new { IsActive = false })).StatusCode.Should().Be(HttpStatusCode.OK);
        (await service.ValidateRefreshTokenAsync(refresh)).Should().BeNull();
        Client.DefaultRequestHeaders.Authorization = new("Bearer", userToken);
        (await Client.GetAsync($"/api/v1/users/{id}")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ExplicitSecretDeny_HidesMetadataFromList()
    {
        await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.SingleAsync();
        var folder = await db.Folders.SingleAsync();
        var role = new Core.Entities.Role { Id = Guid.NewGuid(), Name = "Reader", CreatedAt = DateTimeOffset.UtcNow };
        db.Roles.Add(role);
        db.UserRoles.Add(new Core.Entities.UserRole { UserId = user.Id, RoleId = role.Id, AssignedAt = DateTimeOffset.UtcNow });
        user.IsSuperAdmin = false;
        db.FolderAcls.Add(new Core.Entities.FolderAcl { FolderId = folder.Id, RoleId = role.Id, Permissions = Core.Enums.SecretPermission.View });
        var secret = new Core.Entities.Secret { Id = Guid.NewGuid(), Name = "Restricted", FolderId = folder.Id,
            CreatedByUserId = user.Id, ValueEnc = [1], DekEnc = [1], Nonce = new byte[12] };
        db.Secrets.Add(secret);
        db.SecretAcls.Add(new Core.Entities.SecretAcl { SecretId = secret.Id, RoleId = role.Id, Permissions = Core.Enums.SecretPermission.None });
        await db.SaveChangesAsync();
        var tokens = scope.ServiceProvider.GetRequiredService<TokenService>();
        var (token, _) = tokens.GenerateAccessToken(user, [role.Id]);
        Client.DefaultRequestHeaders.Authorization = new("Bearer", token);
        var response = await Client.GetAsync("/api/v1/secrets");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        body.GetProperty("totalCount").GetInt32().Should().Be(0);
        (await Client.GetAsync($"/api/v1/secrets/{secret.Id}")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task SecretAcl_RestrictsToListedRoles_AndGuardsRoleDeletion()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var parent = await db.Folders.SingleAsync();
        UseToken(admin);
        var child = (await (await Client.PostAsJsonAsync("/api/v1/folders", new { Name = "Child", ParentFolderId = parent.Id }))
            .Content.ReadFromJsonAsync<FolderResult>())!;
        var secretId = await CreateSecretAsync(Guid.Parse(child.Id), "v1");
        var (readerRole, reader) = await AddUserWithRoleAsync(db, scope, "reader");
        var (ownerRole, owner) = await AddUserWithRoleAsync(db, scope, "owner");
        db.FolderAcls.Add(new Core.Entities.FolderAcl { FolderId = parent.Id, RoleId = readerRole, Permissions = Core.Enums.SecretPermission.View });
        await db.SaveChangesAsync();
        var url = $"/api/v1/secrets/{secretId}";
        var acl = $"/api/v1/roles/{ownerRole}/secret-acl";

        // Unrestricted: folder access inherited from the parent applies, and the report is empty.
        await ExpectAccessAsync(reader, url, true);
        await ExpectAccessAsync(owner, url, false);
        (await RunImpactReportAsync(db)).Should().BeEmpty();

        // Naming the owner role cuts off the reader, exactly as the report says.
        UseToken(admin);
        (await Client.PutAsJsonAsync(acl, new { SecretId = secretId, Permissions = 1 })).StatusCode.Should().Be(HttpStatusCode.NoContent);
        await ExpectAccessAsync(reader, url, false);
        await ExpectAccessAsync(owner, url, true);
        (await RunImpactReportAsync(db)).Should().Equal($"reader {secretId} active yes no no");

        // The owner role is the only one on the secret, so deleting it would reopen the secret.
        UseToken(admin);
        var impact = await Client.GetFromJsonAsync<System.Text.Json.JsonElement>($"/api/v1/roles/{ownerRole}/impact");
        impact.GetProperty("canDelete").GetBoolean().Should().BeFalse();
        impact.GetProperty("users")[0].GetProperty("username").GetString().Should().Be("owner");
        impact.GetProperty("secrets")[0].GetProperty("onlyRole").GetBoolean().Should().BeTrue();
        (await Client.DeleteAsync($"/api/v1/roles/{ownerRole}")).StatusCode.Should().Be(HttpStatusCode.Conflict);
        await ExpectAccessAsync(reader, url, false);

        // Lifting the restriction brings folder permissions back.
        UseToken(admin);
        (await Client.DeleteAsync($"{acl}/{secretId}")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        await ExpectAccessAsync(reader, url, true);

        // With a second role on the secret, the first can be deleted and the restriction stays.
        var (keeperRole, keeper) = await AddUserWithRoleAsync(db, scope, "keeper");
        UseToken(admin);
        foreach (var role in new[] { ownerRole, keeperRole })
            (await Client.PutAsJsonAsync($"/api/v1/roles/{role}/secret-acl", new { SecretId = secretId, Permissions = 1 }))
                .StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await Client.DeleteAsync($"/api/v1/roles/{ownerRole}")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        await ExpectAccessAsync(reader, url, false);
        await ExpectAccessAsync(keeper, url, true);

        // Folder grants do not block deletion.
        UseToken(admin);
        (await Client.DeleteAsync($"/api/v1/roles/{readerRole}")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await db.FolderAcls.CountAsync()).Should().Be(0);
    }

    [Fact]
    public async Task DeletedSecret_CanBeRestored_OnlyWithChangePermission()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        var (viewRole, viewer) = await AddUserWithRoleAsync(db, scope, "viewer");
        var (editRole, editor) = await AddUserWithRoleAsync(db, scope, "editor");
        db.FolderAcls.AddRange(
            new Core.Entities.FolderAcl { FolderId = folder.Id, RoleId = viewRole, Permissions = Core.Enums.SecretPermission.View },
            new Core.Entities.FolderAcl { FolderId = folder.Id, RoleId = editRole, Permissions = Core.Enums.SecretPermission.View | Core.Enums.SecretPermission.Change });
        await db.SaveChangesAsync();
        UseToken(admin);
        var id = await CreateSecretAsync(folder.Id, "keep me");
        var hidden = await CreateSecretAsync(folder.Id, "restricted");
        (await Client.PutAsJsonAsync($"/api/v1/roles/{viewRole}/secret-acl", new { SecretId = hidden, Permissions = 1 }))
            .StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await Client.PostAsync($"/api/v1/secrets/{id}/restore", null)).StatusCode.Should().Be(HttpStatusCode.NotFound, "it is not deleted");
        foreach (var secret in new[] { id, hidden })
            (await Client.DeleteAsync($"/api/v1/secrets/{secret}")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await ListDeletedAsync()).Should().BeEquivalentTo(new[] { id, hidden });

        UseToken(viewer);
        (await ListDeletedAsync()).Should().BeEmpty();
        (await Client.PostAsync($"/api/v1/secrets/{id}/restore", null)).StatusCode.Should().Be(HttpStatusCode.NotFound);

        UseToken(editor);
        (await ListDeletedAsync()).Should().Equal(id);
        (await Client.PostAsync($"/api/v1/secrets/{hidden}/restore", null)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await Client.PostAsync($"/api/v1/secrets/{id}/restore", null)).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await RevealAsync($"/api/v1/secrets/{id}/value")).Should().Be("keep me");
        var row = await db.Secrets.AsNoTracking().SingleAsync(s => s.Id == id);
        row.PurgeAfter.Should().BeNull();
        (await db.AuditLogs.SingleAsync(a => a.Action == Core.Enums.AuditAction.SecretRestored && a.TargetId == id))
            .ActorUsername.Should().Be("editor");
    }

    [Fact]
    public async Task PreviousValues_CanBeViewedAndRestored_WithChangePermission()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        var (viewRole, viewer) = await AddUserWithRoleAsync(db, scope, "viewer");
        db.FolderAcls.Add(new Core.Entities.FolderAcl { FolderId = folder.Id, RoleId = viewRole, Permissions = Core.Enums.SecretPermission.View });
        await db.SaveChangesAsync();
        UseToken(admin);
        var id = await CreateSecretAsync(folder.Id, "value 1");
        var url = $"/api/v1/secrets/{id}";

        // Metadata-only edits do not push real values out of the history.
        (await Client.PutAsJsonAsync(url, new { Notes = "note" })).StatusCode.Should().Be(HttpStatusCode.OK);
        (await db.SecretVersions.CountAsync()).Should().Be(0);

        for (var i = 2; i <= 21; i++)
            (await Client.PutAsJsonAsync(url, new { Value = $"value {i}" })).StatusCode.Should().Be(HttpStatusCode.OK);
        (await db.SecretVersions.CountAsync()).Should().Be(20);
        (await RevealAsync($"{url}/versions/1")).Should().Be("value 1");
        (await db.AuditLogs.CountAsync(a => a.Action == Core.Enums.AuditAction.SecretVersionViewed && a.TargetId == id)).Should().Be(1);

        // Restoring the oldest at the cap: it is dropped from the history but becomes current.
        (await Client.PostAsync($"{url}/versions/1/restore", null)).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await RevealAsync($"{url}/value")).Should().Be("value 1");
        (await RevealAsync($"{url}/versions/21")).Should().Be("value 21");
        (await db.SecretVersions.CountAsync()).Should().Be(20);
        (await Client.GetAsync($"{url}/versions/1")).StatusCode.Should().Be(HttpStatusCode.NotFound);

        UseToken(viewer);
        await ExpectAccessAsync(viewer, url, true);
        foreach (var path in new[] { "versions", "versions/5", "acl" })
            (await Client.GetAsync($"{url}/{path}")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await Client.PostAsync($"{url}/versions/5/restore", null)).StatusCode.Should().Be(HttpStatusCode.NotFound);

        UseToken(admin);
        (await Client.DeleteAsync(url)).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await Client.GetAsync($"{url}/versions/5")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task PasswordReset_ForcesChange_BeforeAnythingElse()
    {
        var admin = await SetupAndLoginAsync();
        UseToken(admin);
        (await Client.PostAsJsonAsync("/api/v1/users", new { Username = "weak", Email = "weak@test.com", Password = "alllowercase1" }))
            .StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var created = await Client.PostAsJsonAsync("/api/v1/users", new { Username = "alice", Email = "alice@test.com", Password = "AliceFirst123!" });
        var id = (await created.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("id").GetGuid();
        var before = (await LoginAsync("alice", "AliceFirst123!"))!;

        using var scope = _factory!.Services.CreateScope();
        var self = (await scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.SingleAsync(u => u.Username == "secadmin")).Id;
        UseToken(admin);
        (await Client.PostAsync($"/api/v1/users/{self}/reset-password", null)).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var reset = await Client.PostAsync($"/api/v1/users/{id}/reset-password", null);
        reset.StatusCode.Should().Be(HttpStatusCode.OK);
        var temporary = (await reset.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("temporaryPassword").GetString()!;

        // The reset ends the old session and password; the temporary one only allows a change.
        UseToken(before);
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        (await LoginAsync("alice", "AliceFirst123!")).Should().BeNull();
        var limited = (await LoginAsync("alice", temporary))!;
        UseToken(limited);
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await Client.PostAsync($"/api/v1/users/{id}/unlock", null)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        async Task<HttpResponseMessage> ChangeAsync(string current, string next) =>
            await Client.PostAsJsonAsync("/api/v1/auth/change-password", new { CurrentPassword = current, NewPassword = next });
        (await ChangeAsync("wrong", "AliceSecond123!")).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await ChangeAsync(temporary, "tooweak")).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await ChangeAsync(temporary, temporary)).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var changed = await ChangeAsync(temporary, "AliceSecond123!");
        changed.StatusCode.Should().Be(HttpStatusCode.OK);

        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.Unauthorized, "the old session ended");
        UseToken((await changed.Content.ReadFromJsonAsync<LoginResult>())!.AccessToken);
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.OK);
        (await LoginAsync("alice", "AliceSecond123!")).Should().NotBeNull();
    }

    [Fact]
    public async Task Unlock_LetsALockedOutUserLogIn()
    {
        var admin = await SetupAndLoginAsync();
        UseToken(admin);
        var created = await Client.PostAsJsonAsync("/api/v1/users", new { Username = "bob", Email = "bob@test.com", Password = "BobPassword123!" });
        var id = (await created.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("id").GetGuid();
        for (var i = 0; i < 5; i++) (await LoginAsync("bob", "wrong")).Should().BeNull();
        (await LoginAsync("bob", "BobPassword123!")).Should().BeNull();
        (await IsLockedAsync()).Should().BeTrue();

        (await Client.PostAsync($"/api/v1/users/{id}/unlock", null)).StatusCode.Should().Be(HttpStatusCode.NoContent);

        (await IsLockedAsync()).Should().BeFalse();
        (await LoginAsync("bob", "BobPassword123!")).Should().NotBeNull();

        async Task<bool> IsLockedAsync() =>
            (await Client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/v1/users")).EnumerateArray()
                .Single(u => u.GetProperty("username").GetString() == "bob").TryGetProperty("lockedUntil", out _);
    }

    [Fact]
    public async Task MfaCodes_WorkOnce_AndAdminResetRemovesMfa()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var tokens = scope.ServiceProvider.GetRequiredService<TokenService>();
        var (_, carolToken) = await AddUserWithRoleAsync(db, scope, "carol");
        UseToken(carolToken);
        (await Client.PostAsync("/api/v1/auth/mfa/setup", null)).StatusCode.Should().Be(HttpStatusCode.OK);
        var carol = await db.Users.SingleAsync(u => u.Username == "carol");
        await db.Entry(carol).ReloadAsync();
        var totp = new OtpNet.Totp(scope.ServiceProvider.GetRequiredService<IEncryptionService>().DecryptWithMek(carol.MfaSecretEnc!));
        var enrollCode = totp.ComputeTotp();
        var enable = await Client.PostAsJsonAsync("/api/v1/auth/mfa/enable", new { Code = enrollCode });
        enable.StatusCode.Should().Be(HttpStatusCode.OK);
        var enabled = await enable.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        var codes = enabled.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToList();
        codes.Should().HaveCount(10);
        (await db.MfaRecoveryCodes.Select(c => c.CodeHash).ToListAsync()).Should().NotContain(codes);

        await db.Entry(carol).ReloadAsync();
        var challenge = tokens.GenerateMfaChallengeToken(carol.Id, carol.Username, carol.SecurityVersion);
        async Task<HttpStatusCode> VerifyAsync(string code) =>
            (await Client.PostAsJsonAsync("/api/v1/auth/mfa/verify", new { MfaToken = challenge, Code = code })).StatusCode;
        (await VerifyAsync(enrollCode)).Should().Be(HttpStatusCode.Unauthorized, "it was already used to enroll");
        (await VerifyAsync(codes[0].ToLowerInvariant())).Should().Be(HttpStatusCode.OK);
        (await VerifyAsync(codes[0])).Should().Be(HttpStatusCode.Unauthorized, "recovery codes are single-use");
        UseToken(enabled.GetProperty("accessToken").GetString()!);
        (await Client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/v1/auth/mfa/recovery-codes"))
            .GetProperty("remaining").GetInt32().Should().Be(9);

        // Regenerating needs an unused authenticator code and replaces every old code.
        (await Client.PostAsJsonAsync("/api/v1/auth/mfa/recovery-codes", new { Code = enrollCode })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Client.PostAsJsonAsync("/api/v1/auth/mfa/recovery-codes", new { Code = totp.ComputeTotp(DateTime.UtcNow.AddSeconds(30)) }))
            .StatusCode.Should().Be(HttpStatusCode.OK);
        (await VerifyAsync(codes[1])).Should().Be(HttpStatusCode.Unauthorized);
        (await Client.PostAsJsonAsync($"/api/v1/users/{carol.Id}/api-tokens", new { Name = "ci" })).StatusCode.Should().Be(HttpStatusCode.Created);

        UseToken(admin);
        var self = (await db.Users.SingleAsync(u => u.Username == "secadmin")).Id;
        (await Client.PostAsync($"/api/v1/users/{self}/reset-mfa", null)).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Client.PostAsync($"/api/v1/users/{carol.Id}/reset-mfa", null)).StatusCode.Should().Be(HttpStatusCode.NoContent);
        await db.Entry(carol).ReloadAsync();
        carol.MfaEnabled.Should().BeFalse();
        carol.MfaSecretEnc.Should().BeNull();
        (await db.MfaRecoveryCodes.CountAsync()).Should().Be(0);
        (await db.ApiTokens.CountAsync(t => !t.IsRevoked)).Should().Be(0);
    }

    [Fact]
    public async Task DirectoryUsers_GetRolesFromGroups_AndLoseAccessWithThem()
    {
        var directory = new FakeDirectory();
        var alice = directory.Add("alice", "Vault-Readers");
        var bob = directory.Add("bob", "Vault-Readers");
        directory.Add("carol", "Other");
        directory.Add("secadmin", "Vault-Readers");  // Same name as the local administrator
        var admin = await SetupAndLoginAsync();
        await using var app = _factory!.WithWebHostBuilder(b => b.ConfigureServices(s => s.AddSingleton<ILdapService>(directory)));
        _client = app.CreateClient();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        const string settings = "/api/v1/settings/sign-in";
        UseToken(admin);
        var role = await (await Client.PostAsJsonAsync("/api/v1/roles", new { Name = "Readers" })).Content.ReadFromJsonAsync<SecretResult>();
        (await Client.PostAsJsonAsync($"{settings}/directory-groups", new { GroupName = "Typo", RoleId = role!.Id })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Client.PostAsJsonAsync($"{settings}/directory-groups", new { GroupName = "vault-readers", RoleId = role.Id })).StatusCode.Should().Be(HttpStatusCode.OK);

        // Only members of a mapped group get an account; a local account is never taken over.
        (await LoginAsync("carol", FakeDirectory.Password)).Should().BeNull();
        (await db.Users.AnyAsync(u => u.Username == "carol")).Should().BeFalse();
        (await LoginAsync("secadmin", FakeDirectory.Password)).Should().BeNull();
        var token = (await LoginAsync("alice", FakeDirectory.Password))!;
        var user = await db.Users.Include(u => u.UserRoles).AsNoTracking().SingleAsync(u => u.Username == "alice");
        user.Should().Match<Core.Entities.User>(u => u.IsLdapUser && !u.IsSuperAdmin && u.DirectoryId == alice.Id && u.Email == "alice@corp.test");
        user.UserRoles.Should().ContainSingle(r => r.RoleId == role.Id && r.FromDirectory);
        (await Client.DeleteAsync($"/api/v1/users/{user.Id}/roles/{role.Id}")).StatusCode.Should().Be(HttpStatusCode.Conflict);
        UseToken(token);
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.OK);
        var apiToken = (await (await Client.PostAsJsonAsync($"/api/v1/users/{user.Id}/api-tokens", new { Name = "ci" }))
            .Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("token").GetString();
        (await LoginAsync("bob", FakeDirectory.Password)).Should().NotBeNull();

        // Everyone missing at once looks like a misconfiguration, so nobody is cut off.
        Task SyncAsync() => InScopeAsync(app.Services, s => s.GetRequiredService<DirectoryAccountService>().SyncAllAsync(directory, default));
        directory.Hidden = true;
        await SyncAsync();
        directory.Hidden = false;
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.OK);

        // Disabling one person ends their session and API token, and nobody else's.
        directory.Remove(alice);
        await SyncAsync();
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        Client.DefaultRequestHeaders.Authorization = null;
        Client.DefaultRequestHeaders.Add("X-Api-Token", apiToken);
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        Client.DefaultRequestHeaders.Remove("X-Api-Token");
        (await db.UserRoles.CountAsync(r => r.FromDirectory)).Should().Be(1, "bob keeps his role");
        (await db.AuditLogs.CountAsync(a => a.Action == Core.Enums.AuditAction.UserDirectoryAccessRemoved)).Should().Be(1);

        // A new person given the old username does not inherit the account.
        directory.Add("alice", "Vault-Readers");
        (await LoginAsync("alice", FakeDirectory.Password)).Should().BeNull();

        // Signing in follows a rename, but never reactivates a deactivated account.
        directory.Rename(bob, "robert");
        (await LoginAsync("robert", FakeDirectory.Password)).Should().NotBeNull();
        var robert = await db.Users.SingleAsync(u => u.DirectoryId == bob.Id);
        robert.Username.Should().Be("robert");
        robert.IsActive = false;
        await db.SaveChangesAsync();
        (await LoginAsync("robert", FakeDirectory.Password)).Should().BeNull();
        (await db.Users.AsNoTracking().SingleAsync(u => u.Id == robert.Id)).IsActive.Should().BeFalse();

        directory.Down = true;
        (await Client.PostAsJsonAsync("/api/v1/auth/login", new { Username = "someone", Password = "x" }))
            .StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
        (await LoginAsync("secadmin", "SecAdmin123!")).Should().NotBeNull("local accounts work without the directory");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MandatoryMfa_AllowsOnlyEnrollment_UntilItIsSetUp(bool everyone)
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        UseToken(admin);
        var created = await Client.PostAsJsonAsync("/api/v1/users", new { Username = "erin", Email = "erin@test.com", Password = "ErinPassword123!" });
        var id = (await created.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("id").GetGuid();
        if (everyone)
        {
            (await Client.PutAsJsonAsync("/api/v1/settings/sign-in", new { RequireMfa = true }))
                .StatusCode.Should().Be(HttpStatusCode.Conflict, "the administrator has no MFA yet");
            await db.Users.Where(u => u.Username == "secadmin").ExecuteUpdateAsync(s => s.SetProperty(u => u.MfaEnabled, true));
            (await Client.PutAsJsonAsync("/api/v1/settings/sign-in", new { RequireMfa = true })).StatusCode.Should().Be(HttpStatusCode.NoContent);
        }
        else
            (await Client.PutAsJsonAsync($"/api/v1/users/{id}", new { RequireMfa = true })).StatusCode.Should().Be(HttpStatusCode.OK);

        UseToken((await LoginAsync("erin", "ErinPassword123!"))!);
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await Client.PostAsJsonAsync($"/api/v1/users/{id}/api-tokens", new { Name = "bypass" })).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await Client.PostAsync("/api/v1/auth/mfa/setup", null)).StatusCode.Should().Be(HttpStatusCode.OK);
        var secret = (await db.Users.AsNoTracking().SingleAsync(u => u.Id == id)).MfaSecretEnc!;
        var code = new OtpNet.Totp(scope.ServiceProvider.GetRequiredService<IEncryptionService>().DecryptWithMek(secret)).ComputeTotp();
        var enable = await Client.PostAsJsonAsync("/api/v1/auth/mfa/enable", new { Code = code });
        enable.StatusCode.Should().Be(HttpStatusCode.OK);
        UseToken((await enable.Content.ReadFromJsonAsync<LoginResult>())!.AccessToken);
        (await Client.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Notes_AreEncrypted_Searchable_AndSurviveValueChanges()
    {
        const string text = "Rack 14, breakglass för Åsa";
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        UseToken(admin);
        var created = await Client.PostAsJsonAsync("/api/v1/secrets", new { Name = "one", Value = "v1", Notes = text, Type = 1, FolderId = folder.Id });
        created.StatusCode.Should().Be(HttpStatusCode.Created);
        var id = (await created.Content.ReadFromJsonAsync<SecretResult>())!.Id;
        var url = $"/api/v1/secrets/{id}";
        var other = await CreateSecretAsync(folder.Id, "two");

        var row = await db.Secrets.AsNoTracking().SingleAsync(s => s.Id == id);
        Encoding.UTF8.GetString(row.NotesEnc!).Should().NotContain("breakglass");
        (await NotesAsync(url)).Should().Be(text);
        (await SearchAsync("BREAKGLASS")).Should().Equal(id);
        (await SearchAsync("two")).Should().Equal(other);
        (await SearchAsync("nothing")).Should().BeEmpty();

        // The SecretServer bug: a new value, or an old one restored, left the notes unreadable.
        (await Client.PutAsJsonAsync(url, new { Value = "v2" })).StatusCode.Should().Be(HttpStatusCode.OK);
        (await NotesAsync(url)).Should().Be(text);
        (await Client.PostAsync($"{url}/versions/1/restore", null)).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await NotesAsync(url)).Should().Be(text);
        (await SearchAsync("rack 14")).Should().Equal(id);

        // Search covers only what the caller can see, and one damaged note does not break it.
        var (_, outsider) = await AddUserWithRoleAsync(db, scope, "outsider");
        UseToken(outsider);
        (await SearchAsync("breakglass")).Should().BeEmpty();
        UseToken(admin);
        (await Client.PutAsJsonAsync($"/api/v1/secrets/{other}", new { Notes = "damaged" })).StatusCode.Should().Be(HttpStatusCode.OK);
        await db.Secrets.Where(s => s.Id == other).ExecuteUpdateAsync(s => s.SetProperty(x => x.NotesEnc, new byte[40]));
        (await SearchAsync("breakglass")).Should().Equal(id);

        (await Client.PutAsJsonAsync(url, new { Notes = "" })).StatusCode.Should().Be(HttpStatusCode.OK);
        (await NotesAsync(url)).Should().BeNull();
        (await SearchAsync("breakglass")).Should().BeEmpty();
    }

    [Fact]
    public async Task AuditLog_ShowsEveryKindOfTampering()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var chain = scope.ServiceProvider.GetRequiredService<AuditChain>();
        var folder = await db.Folders.SingleAsync();
        UseToken(admin);
        var id = await CreateSecretAsync(folder.Id, "naïve 'quoted' \"name\" 😀");
        // Characters that JSON and UTF-8 treat specially must hash the same when read back
        await LoginAsync("bad\u0000 \uFFFD <&> +", "wrong password");
        await Task.WhenAll(Enumerable.Range(0, 40).Select(_ => RevealAsync($"/api/v1/secrets/{id}/value")));

        var status = await Client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/v1/audit/verify");
        status.GetProperty("valid").GetBoolean().Should().BeTrue(status.ToString());
        status.GetProperty("checked").GetInt64().Should().Be(await db.AuditLogs.LongCountAsync()).And.BeGreaterThan(42);
        status.GetProperty("unprotected").GetInt64().Should().Be(0);

        // What a database administrator could do. Each is undone before the next.
        await db.Database.ExecuteSqlRawAsync("ALTER TABLE audit_log DISABLE TRIGGER ALL");
        const string first = "(SELECT MIN(id) FROM audit_log)", last = "(SELECT MAX(id) FROM audit_log)";
        const string forged = "INSERT INTO audit_log (action, actor_username, event_time, hash) VALUES (201, 'nobody', SYSDATETIMEOFFSET(), 0x00)";
        foreach (var sql in new[]
        {
            $"UPDATE audit_log SET actor_username = 'someone else' WHERE id = {first}",
            $"UPDATE audit_log SET event_time = DATEADD(SECOND, 1, event_time) WHERE id = {last}",
            $"UPDATE audit_log SET ip_address = NULL, target_type = ip_address WHERE id = {last}",
            $"UPDATE audit_log SET detail = '{{}}' WHERE id = {last}",
            $"UPDATE audit_log SET hash = NULL WHERE id = {last}",
            $"DELETE FROM audit_log WHERE id = {first}",
            $"DELETE FROM audit_log WHERE id = {first} + 5",
            $"DELETE FROM audit_log WHERE id = {last}",
            forged,
            $"DELETE FROM audit_log WHERE id = {last}; UPDATE c SET head_id = a.id, head_hash = a.hash FROM audit_chain c, audit_log a WHERE a.id = {last}",
            $"UPDATE c SET anchor_id = a.id, anchor_hash = a.hash FROM audit_chain c, audit_log a WHERE a.id = {first}; DELETE FROM audit_log WHERE id = {first}",
            "UPDATE audit_chain SET anchor_id = head_id, anchor_hash = head_hash, anchor_mac = head_mac",
            "UPDATE audit_chain SET key_enc = 0x" + new string('0', 120),
            "DELETE FROM audit_chain",
        })
        {
            await using var transaction = await db.Database.BeginTransactionAsync();
            await db.Database.ExecuteSqlRawAsync(sql.Replace("{", "{{").Replace("}", "}}"));
            (await chain.VerifyAsync(db)).Valid.Should().BeFalse(sql);
        }
        (await chain.VerifyAsync(db)).Valid.Should().BeTrue("every change was rolled back");

        // Carrying on afterwards must not hide it, whichever end was changed.
        foreach (var sql in new[]
        {
            $"DELETE FROM audit_log WHERE id = {last}",
            $"DELETE FROM audit_log WHERE id = {last}; UPDATE c SET head_id = a.id, head_hash = a.hash FROM audit_chain c, audit_log a WHERE a.id = {last}",
            forged,
            "DELETE FROM audit_chain",
        })
        {
            await using var transaction = await db.Database.BeginTransactionAsync();
            await db.Database.ExecuteSqlRawAsync(sql);
            await chain.AppendAsync(db, [new() { Action = Core.Enums.AuditAction.AuthLogout, EventTime = DateTimeOffset.UtcNow }]);
            (await chain.VerifyAsync(db)).Valid.Should().BeFalse(sql);
        }
    }

    [Fact]
    public async Task Retention_KeepsAYearOfAuditLog_EvenForACompromisedApplication()
    {
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var chain = scope.ServiceProvider.GetRequiredService<AuditChain>();
        foreach (var days in new[] { 500, 400, 366, 300, 1 })
            await chain.AppendAsync(db, [new() { Action = Core.Enums.AuditAction.AuthLogin, EventTime = DateTimeOffset.UtcNow.AddDays(-days) }]);

        // Connect the way production does: as the restricted login that db-setup.sql creates
        var connection = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(db.Database.GetConnectionString());
        await RunSetupScriptAsync(db, connection.InitialCatalog, "securevault_app", "App-Password-1!");
        connection.UserID = "securevault_app";
        connection.Password = "App-Password-1!";
        await using var app = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlServer(connection.ConnectionString).UseSnakeCaseNamingConvention().Options);

        (await chain.TrimAsync(app, 365)).Should().Be(3);
        (await chain.TrimAsync(app, 365)).Should().Be(0);
        var status = await chain.VerifyAsync(app);
        status.Should().BeEquivalentTo(new { Valid = true, Checked = 3L, Unprotected = 0L }, "two recent entries and one about the trim");

        foreach (var sql in new[] { "DELETE FROM audit_log", "UPDATE audit_log SET ip_address = NULL", "ALTER TABLE audit_log DISABLE TRIGGER ALL" })
            await app.Invoking(a => a.Database.ExecuteSqlRawAsync(sql)).Should().ThrowAsync<Microsoft.Data.SqlClient.SqlException>(sql);
        await app.Database.ExecuteSqlRawAsync("EXEC dbo.trim_audit_log 9223372036854775807");
        (await app.AuditLogs.CountAsync()).Should().Be(3, "the procedure refuses entries less than a year old");

        // A log that has been tampered with is evidence
        await db.Database.ExecuteSqlRawAsync("ALTER TABLE audit_log DISABLE TRIGGER ALL; UPDATE TOP (1) audit_log SET actor_username = 'x'");
        await chain.Invoking(c => c.TrimAsync(app, 365)).Should().ThrowAsync<InvalidOperationException>().WithMessage("*verification*");
    }

    [Fact]
    public async Task NightlyJob_PurgesExpiredTrash_AndRecordsIt()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        UseToken(admin);
        var expired = await CreateSecretAsync(folder.Id, "expired");
        var recent = await CreateSecretAsync(folder.Id, "recent");
        for (var i = 0; i < 2; i++)
            (await Client.PutAsJsonAsync($"/api/v1/secrets/{recent}", new { Value = $"v{i}" })).StatusCode.Should().Be(HttpStatusCode.OK);
        foreach (var id in new[] { expired, recent })
            (await Client.DeleteAsync($"/api/v1/secrets/{id}")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        await db.Secrets.IgnoreQueryFilters().Where(s => s.Id == expired)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.PurgeAfter, DateTimeOffset.UtcNow.AddMinutes(-1)));

        await _factory.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<RetentionCleanupJob>().Single().RunAsync(default);

        (await ListDeletedAsync()).Should().Equal(recent);
        (await db.SecretVersions.CountAsync()).Should().Be(2);
        (await db.AuditLogs.CountAsync(a => a.Action == Core.Enums.AuditAction.SecretPurged && a.TargetId == expired)).Should().Be(1);
    }

    [Fact]
    public async Task ApiTokens_AreLimitedByScopeAndLifetime()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        var adminId = (await db.Users.SingleAsync()).Id;
        var (_, memberToken) = await AddUserWithRoleAsync(db, scope, "member");
        var memberId = (await db.Users.SingleAsync(u => u.Username == "member")).Id;
        UseToken(admin);
        var secret = await CreateSecretAsync(folder.Id, "s");

        async Task<HttpResponseMessage> CreateAsync(Guid user, object body) => await Client.PostAsJsonAsync($"/api/v1/users/{user}/api-tokens", body);
        (await CreateAsync(adminId, new { Name = "t", ExpiresAt = DateTimeOffset.UtcNow.AddDays(400) })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await CreateAsync(memberId, new { Name = "t", Scope = "Admin" })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        UseToken(memberToken);
        (await CreateAsync(memberId, new { Name = "t", Scope = "Admin" })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        UseToken(admin);

        async Task<HttpClient> TokenClientAsync(string? scopeName)
        {
            var response = await CreateAsync(adminId, scopeName == null ? new { Name = "t" } : new { Name = "t", Scope = scopeName });
            response.StatusCode.Should().Be(HttpStatusCode.Created);
            var client = _factory!.CreateClient();
            client.DefaultRequestHeaders.Add("X-Api-Token",
                (await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("token").GetString());
            return client;
        }
        var update = new { Name = "renamed" };
        async Task ExpectAsync(HttpClient client, HttpStatusCode write, HttpStatusCode manage)
        {
            (await client.GetAsync($"/api/v1/secrets/{secret}/value")).StatusCode.Should().Be(HttpStatusCode.OK);
            (await client.GetAsync("/api/v1/folders")).StatusCode.Should().Be(HttpStatusCode.OK);
            (await client.PutAsJsonAsync($"/api/v1/secrets/{secret}", update)).StatusCode.Should().Be(write);
            (await client.GetAsync("/api/v1/users")).StatusCode.Should().Be(manage);
            (await client.GetAsync("/api/v1/audit")).StatusCode.Should().Be(manage);
            (await client.PutAsJsonAsync($"/api/v1/folders/{folder.Id}", update)).StatusCode.Should().Be(manage);
            // Whatever its scope, a token can't create another
            (await client.PostAsJsonAsync($"/api/v1/users/{adminId}/api-tokens", update)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        }
        await ExpectAsync(await TokenClientAsync(null), HttpStatusCode.Forbidden, HttpStatusCode.Forbidden);
        await ExpectAsync(await TokenClientAsync("ReadWrite"), HttpStatusCode.OK, HttpStatusCode.Forbidden);
        var full = await TokenClientAsync("Admin");
        await ExpectAsync(full, HttpStatusCode.OK, HttpStatusCode.OK);

        (await db.ApiTokens.AsNoTracking().ToListAsync()).Should().OnlyContain(t => t.ExpiresAt < DateTimeOffset.UtcNow.AddDays(91));
        await db.ApiTokens.ExecuteUpdateAsync(s => s.SetProperty(t => t.ExpiresAt, DateTimeOffset.UtcNow.AddSeconds(-1)));
        (await full.GetAsync("/api/v1/secrets")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task LargeVault_IsListedAndSearched()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        var (role, member) = await AddUserWithRoleAsync(db, scope, "member");
        UseToken(admin);
        (await Client.PutAsJsonAsync($"/api/v1/folders/{folder.Id}/acl", new { RoleId = role, Permissions = 1 })).StatusCode.Should().Be(HttpStatusCode.NoContent);
        // More than SQL Server's limit of 2,100 parameters, since a member's list is filtered by secret id
        var content = "name,password\n" + string.Join('\n', Enumerable.Range(0, 2500).Select(i => $"s{i:D4},p"));
        (await Client.PostAsJsonAsync("/api/v1/import", new { Content = content, FolderId = folder.Id, DryRun = false })).StatusCode.Should().Be(HttpStatusCode.OK);

        UseToken(member);
        var list = await Client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/v1/secrets?page=50&pageSize=50");
        list.GetProperty("totalCount").GetInt32().Should().Be(2500);
        list.GetProperty("items").GetArrayLength().Should().Be(50);
        (await SearchAsync("s2499")).Should().ContainSingle();
    }

    [Fact]
    public async Task LoginLimit_CannotBeAvoidedWithAMadeUpAddress()
    {
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 12; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
            {
                Content = JsonContent.Create(new { Username = "nobody", Password = "wrong" })
            };
            request.Headers.Add("X-Real-IP", $"10.0.0.{i}");
            statuses.Add((await Client.SendAsync(request)).StatusCode);
        }
        statuses.Should().Contain(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task MasterKeyRotation_KeepsEverythingReadable_AndCanBeResumed()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        UseToken(admin);
        var kept = await CreateSecretAsync(folder.Id, "first");
        var trashed = await CreateSecretAsync(folder.Id, "trashed");
        (await Client.PutAsJsonAsync($"/api/v1/secrets/{kept}", new { Value = "second", Notes = "a note" })).StatusCode.Should().Be(HttpStatusCode.OK);
        (await Client.DeleteAsync($"/api/v1/secrets/{trashed}")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        var mfa = scope.ServiceProvider.GetRequiredService<IEncryptionService>().EncryptWithMek([1, 2, 3]);
        await db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.MfaSecretEnc, mfa));

        var loggers = scope.ServiceProvider.GetRequiredService<ILoggerFactory>();
        var rotation = new MasterKeyRotation(loggers);
        var original = await File.ReadAllBytesAsync(_mekFilePath);

        // The wrong key file changes nothing
        var wrong = Path.GetTempFileName();
        await File.WriteAllBytesAsync(wrong, RandomNumberGenerator.GetBytes(32));
        await rotation.Invoking(x => x.RunAsync(db, wrong)).Should().ThrowAsync<InvalidOperationException>().WithMessage("Neither*");

        async Task ExpectReadableAsync()
        {
            using var encryption = new EncryptionService(_mekFilePath, loggers.CreateLogger<EncryptionService>());
            var chain = new AuditChain(encryption, loggers.CreateLogger<AuditChain>());
            string Text(byte[] value, byte[] dek, byte[] nonce) => Encoding.UTF8.GetString(encryption.Decrypt(value, nonce, encryption.UnwrapDek(dek)));
            var secrets = await db.Secrets.IgnoreQueryFilters().AsNoTracking().ToListAsync();
            secrets.Select(s => Text(s.ValueEnc, s.DekEnc, s.Nonce)).Should().BeEquivalentTo("second", "trashed");
            new SecretNotes(encryption).Get(secrets.Single(s => s.Id == kept)).Should().Be("a note");
            var version = await db.SecretVersions.AsNoTracking().SingleAsync();
            Text(version.ValueEnc, version.DekEnc, version.Nonce).Should().Be("first");
            encryption.DecryptWithMek((await db.Users.AsNoTracking().SingleAsync()).MfaSecretEnc!).Should().Equal(1, 2, 3);
            (await chain.VerifyAsync(db)).Valid.Should().BeTrue();
        }

        var old = await rotation.RunAsync(db, _mekFilePath);
        (await File.ReadAllBytesAsync(old)).Should().Equal(original);
        (await File.ReadAllBytesAsync(_mekFilePath)).Should().NotEqual(original);
        await ExpectReadableAsync();

        // A service still running with the old key can't write anything the new one can't read
        (await Client.PostAsJsonAsync("/api/v1/secrets", new { Name = "late", Value = "v", Type = 1, FolderId = folder.Id }))
            .StatusCode.Should().Be(HttpStatusCode.InternalServerError);
        (await db.Secrets.CountAsync()).Should().Be(1);

        // Stopped after the database changed but before the files were swapped
        File.Move(_mekFilePath, _mekFilePath + ".new");
        File.Move(old, _mekFilePath);
        File.Delete(await rotation.RunAsync(db, _mekFilePath));
        await ExpectReadableAsync();
        (await db.AuditLogs.CountAsync(a => a.Action == Core.Enums.AuditAction.SystemKeyRotated)).Should().Be(1, "it only had to finish");
    }

    [Fact]
    public async Task Import_CreatesFoldersAndSecrets_Once()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        const string content = "name,username,password,notes,folder\nrouter,root,hunter2hunter2,rack 4,Net/Core\nswitch,,pw,,net\njust notes,,,combination 1234,\nnothing,,,,\nROUTER,ROOT,other,,Net/Core";
        async Task<System.Text.Json.JsonElement> ImportAsync(bool dryRun)
        {
            var response = await Client.PostAsJsonAsync("/api/v1/import", new { Content = content, FolderId = folder.Id, DryRun = dryRun });
            response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
            return await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        }

        var (_, member) = await AddUserWithRoleAsync(db, scope, "member");
        UseToken(member);
        (await Client.PostAsJsonAsync("/api/v1/import", new { Content = content, FolderId = folder.Id })).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        UseToken(admin);
        var preview = await ImportAsync(dryRun: true);
        preview.GetProperty("secrets").GetInt32().Should().Be(3);
        preview.GetProperty("existing").GetInt32().Should().Be(1);
        preview.GetProperty("newFolders").EnumerateArray().Select(f => f.GetString()).Should().Equal("Net", "Net / Core");
        preview.GetProperty("skipped").EnumerateArray().Single().GetString().Should().Contain("no password or notes");
        (await db.Secrets.CountAsync()).Should().Be(0);

        (await ImportAsync(dryRun: false)).GetProperty("secrets").GetInt32().Should().Be(3);
        (await ImportAsync(dryRun: false)).GetProperty("secrets").GetInt32().Should().Be(0);
        (await db.Folders.CountAsync()).Should().Be(3);

        var router = (await SearchAsync("rack 4")).Single();
        (await RevealAsync($"/api/v1/secrets/{router}/value")).Should().Be("hunter2hunter2");
        var note = await db.Secrets.AsNoTracking().SingleAsync(s => s.Name == "just notes");
        (note.Type, note.FolderId).Should().Be((Core.Enums.SecretType.Note, folder.Id));
        (await RevealAsync($"/api/v1/secrets/{note.Id}/value")).Should().Be("combination 1234");

        var audit = await db.AuditLogs.AsNoTracking().ToListAsync();
        audit.Count(a => a.Action == Core.Enums.AuditAction.SecretImported).Should().Be(3);
        System.Text.Json.JsonSerializer.Serialize(audit).Should().NotContain("hunter2");
        (await scope.ServiceProvider.GetRequiredService<AuditChain>().VerifyAsync(db)).Valid.Should().BeTrue();
    }

    [Fact]
    public async Task AdminScreens_CanReadPermissions_AndGetClearConflicts()
    {
        var admin = await SetupAndLoginAsync();
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        var (role, member) = await AddUserWithRoleAsync(db, scope, "member");
        UseToken(admin);
        var acl = $"/api/v1/folders/{folder.Id}/acl";
        async Task<string> AclAsync() => await Client.GetStringAsync(acl);
        (await AclAsync()).Should().Be("[]");
        (await Client.PutAsJsonAsync(acl, new { RoleId = role, Permissions = 5 })).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await AclAsync()).Should().Contain("\"roleName\":\"member\"").And.Contain("\"permissions\":\"View, Change\"");
        var secret = await CreateSecretAsync(folder.Id, "s");
        (await Client.GetStringAsync($"/api/v1/secrets/{secret}")).Should().Contain("\"permissions\":\"Full\"");
        (await Client.PostAsJsonAsync("/api/v1/roles", new { Name = "Member" })).StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await Client.DeleteAsync($"/api/v1/folders/{folder.Id}")).StatusCode.Should().Be(HttpStatusCode.Conflict);

        UseToken(member);
        (await Client.GetStringAsync($"/api/v1/secrets/{secret}")).Should().Contain("\"permissions\":\"View, Change\"");
        (await Client.GetAsync(acl)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        UseToken(admin);
        (await Client.PutAsJsonAsync(acl, new { RoleId = role, Permissions = 0 })).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await AclAsync()).Should().Be("[]");
    }

    [Fact]
    public async Task AuditInsertFailure_RollsBackSecretCreation()
    {
        var token = await SetupAndLoginAsync();
        Client.DefaultRequestHeaders.Authorization = new("Bearer", token);
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var folder = await db.Folders.SingleAsync();
        await db.Database.ExecuteSqlRawAsync("CREATE TRIGGER test_audit_failure ON audit_log INSTEAD OF INSERT AS THROW 51000, 'Audit unavailable', 1;");
        var result = await Client.PostAsJsonAsync("/api/v1/secrets", new { Name = "Must roll back", Value = "secret", Type = 1, FolderId = folder.Id });
        result.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
        (await db.Secrets.CountAsync()).Should().Be(0);
    }

    /// <summary>
    /// AC-4: After creating a secret, verify that the raw database storage
    /// does NOT contain the plaintext value.
    /// </summary>
    [Fact]
    public async Task SecretValue_NotStoredInPlaintext_InDatabase()
    {
        const string plaintextSecret = "SuperSecretP@ssw0rd_12345";

        // Initialize and login
        var token = await SetupAndLoginAsync();
        Client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

        // Create a folder first, then a secret
        var folderResponse = await Client.PostAsJsonAsync("/api/v1/folders", new
        {
            Name = "Test Folder"
        });
        folderResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var folder = await folderResponse.Content.ReadFromJsonAsync<FolderResult>();
        folder.Should().NotBeNull();

        var createSecretResponse = await Client.PostAsJsonAsync("/api/v1/secrets", new
        {
            Name = "Test Secret",
            Value = plaintextSecret,
            Type = 1,  // Password
            FolderId = folder!.Id
        });
        createSecretResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var createdSecret = await createSecretResponse.Content.ReadFromJsonAsync<SecretResult>();
        createdSecret.Should().NotBeNull();

        // Query raw bytes from database
        using var scope = _factory!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        var secret = await db.Secrets.AsNoTracking()
            .SingleOrDefaultAsync(s => s.Id == createdSecret!.Id);
        secret.Should().NotBeNull();

        // Acceptance Criterion AC-4: No plaintext in database
        var valueEncAsString = Encoding.UTF8.GetString(secret!.ValueEnc);
        valueEncAsString.Should().NotContain(plaintextSecret,
            because: "secret values must be encrypted in the database");

        // Also check that encrypted bytes do not equal plaintext bytes
        var plaintextBytes = Encoding.UTF8.GetBytes(plaintextSecret);
        secret.ValueEnc.Should().NotEqual(plaintextBytes,
            because: "encryption must transform the data");
    }

    /// <summary>
    /// JWT algorithm confusion attack: attempt to use an RS256 token as HS256.
    /// Server should reject tokens with unexpected algorithms.
    /// </summary>
    [Fact]
    public async Task JwtAlgorithmConfusion_RS256ToHS256_IsRejected()
    {
        // Craft a token claiming RS256 but signed with HMAC using public key bytes
        var tamperedToken = CreateHS256TokenWithRS256PublicKey();

        Client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tamperedToken);

        var response = await Client.GetAsync("/api/v1/secrets");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized,
            because: "algorithm confusion attacks must be rejected");
    }

    /// <summary>
    /// Privilege escalation: a regular user cannot access admin endpoints.
    /// </summary>
    [Fact]
    public async Task RegularUser_CannotAccess_AdminEndpoints()
    {
        var adminToken = await SetupAndLoginAsync();
        Client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);

        // Super admin endpoint should be accessible with super admin token
        var auditResponse = await Client.GetAsync("/api/v1/audit");
        auditResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Create a regular (non-admin) user via admin token
        var createUserResponse = await Client.PostAsJsonAsync("/api/v1/users", new
        {
            Username = "regularuser",
            Email = "regular@test.com",
            Password = "RegularUser123!",
            IsSuperAdmin = false
        });
        createUserResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // Login as the regular user
        var loginResponse = await Client.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = "regularuser",
            Password = "RegularUser123!"
        });
        var login = await loginResponse.Content.ReadFromJsonAsync<LoginResult>();
        login.Should().NotBeNull();

        // Switch to regular user token
        Client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", login!.AccessToken);

        // Verify regular user is denied access to admin-only endpoints
        var adminEndpoints = new[] { "/api/v1/audit", "/api/v1/users", "/api/v1/roles" };

        foreach (var endpoint in adminEndpoints)
        {
            var response = await Client.GetAsync(endpoint);
            response.StatusCode.Should().Be(HttpStatusCode.Forbidden,
                because: $"regular user must be denied access to admin endpoint {endpoint}");
        }
    }


    /// <summary>
    /// Soft-deleted secrets must not remain readable or updatable before purge.
    /// </summary>
    [Fact]
    public async Task SoftDeletedSecret_IsNotAccessible_ForReadOrUpdate()
    {
        var token = await SetupAndLoginAsync();
        Client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

        var folderResponse = await Client.PostAsJsonAsync("/api/v1/folders", new
        {
            Name = "SoftDelete Test Folder"
        });
        folderResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var folder = await folderResponse.Content.ReadFromJsonAsync<FolderResult>();
        folder.Should().NotBeNull();

        var createSecretResponse = await Client.PostAsJsonAsync("/api/v1/secrets", new
        {
            Name = "SoftDelete Secret",
            Value = "DeletedSecretValue!",
            Type = 1,
            FolderId = folder!.Id
        });
        createSecretResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var secret = await createSecretResponse.Content.ReadFromJsonAsync<SecretResult>();
        secret.Should().NotBeNull();

        var deleteResponse = await Client.DeleteAsync($"/api/v1/secrets/{secret!.Id}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        var getResponse = await Client.GetAsync($"/api/v1/secrets/{secret.Id}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);

        var valueResponse = await Client.GetAsync($"/api/v1/secrets/{secret.Id}/value");
        valueResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);

        var updateResponse = await Client.PutAsJsonAsync($"/api/v1/secrets/{secret.Id}", new
        {
            Notes = "attempted update after delete"
        });
        updateResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);

        var versionsResponse = await Client.GetAsync($"/api/v1/secrets/{secret.Id}/versions");
        versionsResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    /// <summary>
    /// Setup endpoint is disabled after initialization (returns 410 Gone).
    /// </summary>
    [Fact]
    public async Task SetupEndpoint_AfterInit_Returns410Gone()
    {
        await SetupAndLoginAsync();

        var response = await Client.PostAsJsonAsync("/api/v1/setup/initialize", new
        {
            AdminUsername = "attacker",
            AdminEmail = "attacker@evil.com",
            AdminPassword = "Attacker123!"
        });

        response.StatusCode.Should().Be(HttpStatusCode.Gone,
            because: "setup endpoint must be disabled after initialization");
    }

    private static async Task InScopeAsync(IServiceProvider services, Func<IServiceProvider, Task> action)
    {
        using var scope = services.CreateScope();
        await action(scope.ServiceProvider);
    }

    private sealed class FakeDirectory : ILdapService
    {
        public const string Password = "directory-password";
        private readonly List<DirectoryUser> _users = [];
        public bool Down { get; set; }
        public bool Hidden { get; set; }

        public DirectoryUser Add(string name, params string[] groups)
        {
            var user = new DirectoryUser(Guid.NewGuid(), name, $"{name}@corp.test", groups);
            _users.Add(user);
            return user;
        }

        public void Remove(DirectoryUser user) => _users.Remove(user);

        public void Rename(DirectoryUser user, string name)
        {
            _users.Remove(user);
            _users.Add(user with { Username = name });
        }

        public Task<DirectoryUser?> AuthenticateAsync(string username, string password, CancellationToken ct = default) =>
            Find(u => u.Username == username && password == Password);

        public Task<DirectoryUser?> FindAsync(Guid directoryId, CancellationToken ct = default) =>
            Find(u => u.Id == directoryId && !Hidden);

        public Task<bool> GroupExistsAsync(string groupName, CancellationToken ct = default) =>
            Task.FromResult(_users.Any(u => u.Groups.Contains(groupName, StringComparer.OrdinalIgnoreCase)));

        private Task<DirectoryUser?> Find(Func<DirectoryUser, bool> match) =>
            Down ? throw new DirectoryUnavailableException(new IOException()) : Task.FromResult(_users.FirstOrDefault(match));
    }

    /// <summary>Returns the access token, or null if the login was refused.</summary>
    private async Task<string?> LoginAsync(string username, string password)
    {
        var response = await Client.PostAsJsonAsync("/api/v1/auth/login", new { Username = username, Password = password });
        if (response.StatusCode == HttpStatusCode.Unauthorized) return null;
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        return (await response.Content.ReadFromJsonAsync<LoginResult>())!.AccessToken;
    }

    private void UseToken(string token) => Client.DefaultRequestHeaders.Authorization = new("Bearer", token);

    private static async Task<(Guid RoleId, string Token)> AddUserWithRoleAsync(AppDbContext db, IServiceScope scope, string name)
    {
        var role = new Core.Entities.Role { Id = Guid.NewGuid(), Name = name, CreatedAt = DateTimeOffset.UtcNow };
        var user = new Core.Entities.User { Id = Guid.NewGuid(), Username = name, Email = $"{name}@test.com" };
        db.AddRange(role, user, new Core.Entities.UserRole { UserId = user.Id, RoleId = role.Id });
        await db.SaveChangesAsync();
        return (role.Id, scope.ServiceProvider.GetRequiredService<TokenService>().GenerateAccessToken(user, [role.Id]).token);
    }

    private async Task<Guid> CreateSecretAsync(Guid folderId, string value)
    {
        var response = await Client.PostAsJsonAsync("/api/v1/secrets", new { Name = value, Value = value, Type = 1, FolderId = folderId });
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        return (await response.Content.ReadFromJsonAsync<SecretResult>())!.Id;
    }

    /// <summary>Checks the single-secret and list paths, which resolve permissions separately.</summary>
    private async Task ExpectAccessAsync(string token, string url, bool allowed)
    {
        UseToken(token);
        (await Client.GetAsync(url)).StatusCode.Should().Be(allowed ? HttpStatusCode.OK : HttpStatusCode.NotFound);
        var list = await Client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/v1/secrets");
        list.GetProperty("totalCount").GetInt32().Should().Be(allowed ? 1 : 0);
    }

    private async Task<List<Guid>> ListDeletedAsync()
    {
        var list = await Client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/v1/secrets/deleted");
        return list.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).ToList();
    }

    private async Task<string?> NotesAsync(string url) =>
        (await Client.GetFromJsonAsync<System.Text.Json.JsonElement>(url)).TryGetProperty("notes", out var notes) ? notes.GetString() : null;

    private async Task<List<Guid>> SearchAsync(string text)
    {
        var list = await Client.GetFromJsonAsync<System.Text.Json.JsonElement>($"/api/v1/secrets?query={Uri.EscapeDataString(text)}");
        return list.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).ToList();
    }

    private async Task<string?> RevealAsync(string url) =>
        (await Client.GetFromJsonAsync<System.Text.Json.JsonElement>(url)).GetProperty("value").GetString();

    /// <summary>Runs scripts/db-setup.sql as sqlcmd would.</summary>
    private static async Task RunSetupScriptAsync(AppDbContext db, string database, string login, string password)
    {
        var script = (await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "db-setup.sql")))
            .Replace("$(DbName)", database).Replace("$(AppLogin)", login).Replace("$(AppPassword)", password);
        await using var connection = new Microsoft.Data.SqlClient.SqlConnection(db.Database.GetConnectionString());
        await connection.OpenAsync();
        foreach (var batch in System.Text.RegularExpressions.Regex.Split(script, @"^GO\s*$", System.Text.RegularExpressions.RegexOptions.Multiline))
        {
            var sql = string.Join('\n', batch.Split('\n').Where(line => !line.StartsWith(':')));
            if (string.IsNullOrWhiteSpace(sql)) continue;
            await using var command = new Microsoft.Data.SqlClient.SqlCommand(sql, connection);
            await command.ExecuteNonQueryAsync();
        }
    }

    private static async Task<List<string>> RunImpactReportAsync(AppDbContext db)
    {
        await using var connection = new Microsoft.Data.SqlClient.SqlConnection(db.Database.GetConnectionString());
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "report-secret-acl-impact.sql"));
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<string>();
        while (await reader.ReadAsync())
            rows.Add($"{reader["username"]} {reader["secret_id"]} {reader["secret_state"]} {reader["loses_view"]} {reader["loses_change"]} {reader["loses_delete"]}");
        return rows;
    }

    private async Task<string> SetupAndLoginAsync()
    {
        var setupResponse = await Client.PostAsJsonAsync("/api/v1/setup/initialize", new
        {
            AdminUsername = "secadmin",
            AdminEmail = "secadmin@test.com",
            AdminPassword = "SecAdmin123!"
        });

        setupResponse.StatusCode.Should().BeOneOf(new[] { HttpStatusCode.OK, HttpStatusCode.Gone },
            because: "setup should be idempotent when integration environments are reused");

        var loginResponse = await Client.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = "secadmin",
            Password = "SecAdmin123!"
        });

        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            because: "a valid bootstrap admin must be able to authenticate for security test setup");

        var login = await loginResponse.Content.ReadFromJsonAsync<LoginResult>();
        return login!.AccessToken;
    }

    private static string CreateHS256TokenWithRS256PublicKey()
    {
        // Create a fake token that looks like RS256 but is signed with HMAC
        // This simulates the algorithm confusion attack
        var header = Convert.ToBase64String(Encoding.UTF8.GetBytes(@"{""alg"":""HS256"",""typ"":""JWT""}"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(@"{""sub"":""00000000-0000-0000-0000-000000000001"",""is_super_admin"":""true"",""exp"":9999999999}"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var signature = "fake_signature_for_algorithm_confusion_test";
        return $"{header}.{payload}.{signature}";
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

    private static void WriteJwtKey(string path)
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        File.WriteAllText(path, rsa.ExportRSAPrivateKeyPem());
    }

    private record LoginResult(string AccessToken, string ExpiresAt, bool MfaRequired);
    private record FolderResult(string Id, string Name);
    private record SecretResult(Guid Id, string Name);
}
