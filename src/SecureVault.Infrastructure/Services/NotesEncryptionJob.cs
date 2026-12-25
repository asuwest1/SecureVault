using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// Encrypts notes left in plaintext by versions before December 2026, once, at startup. Also
/// covers a database restored from an old backup. The vault is usable while it runs.
/// </summary>
public class NotesEncryptionJob : BackgroundService
{
    private const int BatchSize = 200;
    private static readonly TimeSpan RetryDelay = TimeSpan.FromMinutes(1);
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<NotesEncryptionJob> _logger;

    public NotesEncryptionJob(IServiceScopeFactory scopeFactory, ILogger<NotesEncryptionJob> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var count = await EncryptAllAsync(_scopeFactory, stoppingToken);
                if (count > 0) _logger.LogInformation("Encrypted the notes of {Count} secrets", count);
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Encrypting existing notes failed; will retry in {Delay}. " +
                    "Check that the database is reachable and its migrations are applied.", RetryDelay);
            }
            await Task.Delay(RetryDelay, stoppingToken);
        }
    }

    /// <summary>Returns how many secrets were converted. Safe to repeat or interrupt.</summary>
    public static async Task<int> EncryptAllAsync(IServiceScopeFactory scopeFactory, CancellationToken ct)
    {
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var notes = scope.ServiceProvider.GetRequiredService<SecretNotes>();
        var total = 0;

        while (true)
        {
            // Includes secrets in the trash
            var batch = await db.Secrets.IgnoreQueryFilters().AsNoTracking()
                .Where(s => s.LegacyNotes != null)
                .OrderBy(s => s.Id)
                .Select(s => new { s.Id, s.LegacyNotes })
                .Take(BatchSize)
                .ToListAsync(ct);
            if (batch.Count == 0) break;

            foreach (var row in batch)
            {
                var (notesEnc, notesDekEnc) = notes.Encrypt(row.LegacyNotes);
                // Skips the row if someone saved new notes since it was read. An empty string
                // has nothing to encrypt, and must not erase notes that already are.
                total += await db.Secrets.IgnoreQueryFilters()
                    .Where(s => s.Id == row.Id && s.LegacyNotes != null)
                    .ExecuteUpdateAsync(s => s
                        .SetProperty(x => x.NotesEnc, x => notesEnc ?? x.NotesEnc)
                        .SetProperty(x => x.NotesDekEnc, x => notesDekEnc ?? x.NotesDekEnc)
                        .SetProperty(x => x.LegacyNotes, (string?)null), ct);
            }
        }

        if (total > 0)
            await scope.ServiceProvider.GetRequiredService<IAuditService>().LogAsync(
                AuditAction.SystemNotesEncrypted, actorUsername: "system",
                detail: new Dictionary<string, object?> { ["count"] = total }, cancellationToken: ct);
        return total;
    }
}
