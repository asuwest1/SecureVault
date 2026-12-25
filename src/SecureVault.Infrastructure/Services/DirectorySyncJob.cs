using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Interfaces;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// Regularly re-checks directory accounts, so disabling someone in AD also ends their vault
/// sessions and API tokens. If the directory is down, access stays as it is until the next run.
/// </summary>
public class DirectorySyncJob : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<DirectorySyncJob> _logger;
    private readonly TimeSpan _interval;

    public DirectorySyncJob(IServiceScopeFactory scopeFactory, IConfiguration configuration, ILogger<DirectorySyncJob> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _interval = TimeSpan.FromMinutes(Math.Clamp(configuration.GetValue("Auth:Ldap:SyncMinutes", 15), 1, 1440));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_interval);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                await scope.ServiceProvider.GetRequiredService<DirectoryAccountService>()
                    .SyncAllAsync(scope.ServiceProvider.GetRequiredService<ILdapService>(), stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Directory sync failed; will retry in {Interval}", _interval);
            }
        }
    }
}
