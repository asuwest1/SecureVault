using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// Runs at midnight UTC: empties the trash of secrets past their purge date, caps version
/// history, and checks the audit log before removing entries past the retention period.
/// </summary>
public class RetentionCleanupJob : BackgroundService
{
    private const int MaxVersions = 20;
    public const int MinimumAuditDays = 365;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<RetentionCleanupJob> _logger;
    private readonly int _auditDays;

    public RetentionCleanupJob(
        IServiceScopeFactory scopeFactory, IConfiguration configuration, ILogger<RetentionCleanupJob> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _auditDays = configuration.GetValue("Logging:AuditRetentionDays", MinimumAuditDays);
        if (_auditDays < MinimumAuditDays)
        {
            logger.LogWarning("Logging:AuditRetentionDays is {Days}; using the minimum of {Minimum}",
                _auditDays, MinimumAuditDays);
            _auditDays = MinimumAuditDays;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await WaitUntilMidnightUtcAsync(stoppingToken);
            await RunAsync(stoppingToken);
        }
    }

    /// <summary>One failing step does not stop the others.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        await StepAsync("Emptying the trash", PurgeSecretsAsync, ct);
        await StepAsync("Trimming version history", TrimVersionsAsync, ct);
        await StepAsync("Checking and trimming the audit log", TrimAuditLogAsync, ct);
    }

    private async Task StepAsync(string name, Func<IServiceProvider, CancellationToken, Task<int>> step, CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            _logger.LogInformation("{Step}: {Count} removed", name, await step(scope.ServiceProvider, ct));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogCritical(ex, "{Step} failed", name);
        }
    }

    private static async Task<int> PurgeSecretsAsync(IServiceProvider services, CancellationToken ct)
    {
        var db = services.GetRequiredService<AppDbContext>();
        var audit = services.GetRequiredService<IAuditService>();
        var now = DateTimeOffset.UtcNow;
        var due = await db.Secrets.IgnoreQueryFilters().AsNoTracking()
            .Where(s => s.DeletedAt != null && s.PurgeAfter <= now)
            .Select(s => new { s.Id, s.Name })
            .ToListAsync(ct);

        var purged = 0;
        foreach (var secret in due)
        {
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            // Skipped if it was restored in the meantime
            if (await db.Secrets.IgnoreQueryFilters()
                    .Where(s => s.Id == secret.Id && s.DeletedAt != null && s.PurgeAfter <= now)
                    .ExecuteDeleteAsync(ct) == 0) continue;
            await audit.LogAsync(AuditAction.SecretPurged, actorUsername: "system", targetType: "Secret",
                targetId: secret.Id, detail: new() { ["name"] = secret.Name }, cancellationToken: ct);
            await transaction.CommitAsync(ct);
            purged++;
        }
        return purged;
    }

    private static async Task<int> TrimVersionsAsync(IServiceProvider services, CancellationToken ct)
    {
        var db = services.GetRequiredService<AppDbContext>();
        return await db.SecretVersions
            .Where(v => db.SecretVersions.Count(o => o.SecretId == v.SecretId && o.VersionNumber > v.VersionNumber) >= MaxVersions)
            .ExecuteDeleteAsync(ct);
    }

    private Task<int> TrimAuditLogAsync(IServiceProvider services, CancellationToken ct) =>
        services.GetRequiredService<AuditChain>().TrimAsync(services.GetRequiredService<AppDbContext>(), _auditDays, ct);

    private static async Task WaitUntilMidnightUtcAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        await Task.Delay(new DateTimeOffset(now.UtcDateTime.Date.AddDays(1), TimeSpan.Zero) - now, ct);
    }
}
