using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using SecureVault.Infrastructure.Data;
using SecureVault.Infrastructure.Services;

namespace SecureVault.Api.Services;

/// <summary>
/// Commands an administrator runs on the server, instead of starting the web application:
/// "SecureVault.Api migrate" and "SecureVault.Api rotate-key".
/// </summary>
public static class MaintenanceCommands
{
    /// <summary>Returns the exit code, or null if this is a normal start.</summary>
    public static async Task<int?> TryRunAsync(string[] args)
    {
        if (args is not ["migrate" or "rotate-key", ..]) return null;

        var configuration = new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json")
            .AddEnvironmentVariables()
            .Build();
        using var loggers = LoggerFactory.Create(b => b.AddSimpleConsole(o => o.SingleLine = true)
            .AddFilter("Microsoft", LogLevel.Warning));
        var log = loggers.CreateLogger("SecureVault");
        try
        {
            // The service's own login cannot change the schema, so migrate accepts another one
            var connection = (args[0] == "migrate" ? configuration["SECUREVAULT_ADMIN_CONNECTION"] : null)
                ?? configuration.GetConnectionString("Default");
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlServer(connection, sql => sql.CommandTimeout(600))
                .UseSnakeCaseNamingConvention()
                .Options;
            await using var db = new AppDbContext(options);

            if (args[0] == "migrate")
            {
                await db.Database.MigrateAsync();
                log.LogInformation("The database is up to date.");
            }
            else
            {
                var old = await new MasterKeyRotation(loggers).RunAsync(db, EncryptionService.KeyFilePath(configuration));
                log.LogInformation("Done. The old key is in {File}", old);
            }
            return 0;
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or SqlException)
        {
            log.LogError("{Command} failed: {Message}", args[0], ex.Message);
            return 1;
        }
    }
}
