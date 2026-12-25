using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Entities;
using SecureVault.Core.Enums;
using SecureVault.Infrastructure.Data;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// Replaces the master key. Only the keys it protects are re-encrypted; secret values stay as
/// they are. The database changes in one transaction, then the key files are swapped. If it stops
/// between the two, running it again finishes the job.
/// </summary>
public class MasterKeyRotation
{
    private readonly ILoggerFactory _loggers;

    public MasterKeyRotation(ILoggerFactory loggers) => _loggers = loggers;

    /// <summary>Returns the path the old key was moved to.</summary>
    public async Task<string> RunAsync(AppDbContext db, string keyFile, CancellationToken ct = default)
    {
        var newFile = keyFile + ".new";
        var oldFile = $"{keyFile}.old-{DateTime.UtcNow:yyyyMMddHHmmss}";
        var log = _loggers.CreateLogger<MasterKeyRotation>();

        var state = await db.AuditChainStates.AsNoTracking().SingleOrDefaultAsync(ct)
            ?? throw new InvalidOperationException("This vault has not been set up yet. Just replace the key file.");

        // The new key is on disk before anything depends on it
        if (!File.Exists(newFile)) WriteKey(newFile);

        using var current = Load(keyFile);
        using var next = Load(newFile);

        if (CanUnwrap(next, state.KeyEnc))
            log.LogInformation("The database already uses the new key. Finishing an interrupted rotation.");
        else if (!CanUnwrap(current, state.KeyEnc))
            throw new InvalidOperationException($"Neither {keyFile} nor {newFile} is this database's master key. Nothing was changed.");
        else
            await RewrapAsync(db, current, next, log, ct);

        File.Replace(newFile, keyFile, oldFile);
        return oldFile;
    }

    private async Task RewrapAsync(
        AppDbContext db, EncryptionService current, EncryptionService next, ILogger log, CancellationToken ct)
    {
        byte[] Rewrap(byte[] wrapped, string what)
        {
            byte[] key;
            try
            {
                key = current.UnwrapDek(wrapped);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                throw new InvalidOperationException($"Could not decrypt the key of {what}. Nothing was changed.", ex);
            }
            try { return next.WrapDek(key); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);

        var secrets = await db.Secrets.IgnoreQueryFilters().AsNoTracking()
            .Select(s => new { s.Id, s.DekEnc, s.NotesDekEnc }).ToListAsync(ct);
        foreach (var s in secrets)
        {
            var dek = Rewrap(s.DekEnc, $"secret {s.Id}");
            var notesDek = s.NotesDekEnc == null ? null : Rewrap(s.NotesDekEnc, $"the notes of secret {s.Id}");
            await db.Secrets.IgnoreQueryFilters().Where(x => x.Id == s.Id).ExecuteUpdateAsync(u => u
                .SetProperty(x => x.DekEnc, dek).SetProperty(x => x.NotesDekEnc, notesDek), ct);
        }

        var versions = await db.SecretVersions.AsNoTracking().Select(v => new { v.Id, v.DekEnc }).ToListAsync(ct);
        foreach (var v in versions)
        {
            var dek = Rewrap(v.DekEnc, $"secret version {v.Id}");
            await db.SecretVersions.Where(x => x.Id == v.Id).ExecuteUpdateAsync(u => u.SetProperty(x => x.DekEnc, dek), ct);
        }

        var users = await db.Users.AsNoTracking().Where(u => u.MfaSecretEnc != null)
            .Select(u => new { u.Id, u.MfaSecretEnc }).ToListAsync(ct);
        foreach (var user in users)
        {
            var secret = Rewrap(user.MfaSecretEnc!, $"user {user.Id}'s MFA");
            await db.Users.Where(x => x.Id == user.Id).ExecuteUpdateAsync(u => u.SetProperty(x => x.MfaSecretEnc, secret), ct);
        }

        // Read again now that this transaction holds it
        var chainKey = Rewrap((await db.AuditChainStates.AsNoTracking().SingleAsync(ct)).KeyEnc, "the audit log");
        await db.AuditChainStates.ExecuteUpdateAsync(u => u.SetProperty(x => x.KeyEnc, chainKey), ct);

        await new AuditChain(next, _loggers.CreateLogger<AuditChain>()).AppendAsync(db, [new AuditLog
        {
            Action = AuditAction.SystemKeyRotated,
            ActorUsername = "system",
            Detail = new() { ["secrets"] = secrets.Count, ["versions"] = versions.Count, ["mfa_users"] = users.Count },
            EventTime = DateTimeOffset.UtcNow
        }], ct);
        await transaction.CommitAsync(ct);
        log.LogInformation("Re-encrypted the keys of {Secrets} secrets, {Versions} versions and {Users} MFA users",
            secrets.Count, versions.Count, users.Count);
    }

    private static bool CanUnwrap(EncryptionService encryption, byte[] wrapped)
    {
        try
        {
            CryptographicOperations.ZeroMemory(encryption.UnwrapDek(wrapped));
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private EncryptionService Load(string file) => new(file, _loggers.CreateLogger<EncryptionService>());

    private static void WriteKey(string file)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            using var stream = new FileStream(file, FileMode.CreateNew, FileAccess.Write);
            stream.Write(key);
            stream.Flush(flushToDisk: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
