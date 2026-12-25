using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Entities;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;

namespace SecureVault.Infrastructure.Services;

/// <param name="Checked">Entries whose hashes were checked.</param>
/// <param name="Unprotected">Entries written before the chain started, which nothing can vouch for.</param>
public record AuditChainResult(
    bool Valid, long Checked, long Unprotected, DateTimeOffset? Since, long? ProblemEntryId, string? Problem);

/// <summary>
/// Links audit entries with keyed hashes, so that changing, adding, removing or reordering
/// entries directly in the database shows up. The key is wrapped by the master key, so a database
/// administrator cannot forge a hash. One thing it cannot show is the whole database being put
/// back to an earlier state; the hashes sent to syslog are there for that.
/// </summary>
public class AuditChain
{
    private const int HashSize = 32;
    private const string Lock =
        "DECLARE @r int; EXEC @r = sp_getapplock @Resource=N'SecureVault.AuditChain', @LockMode=N'Exclusive', " +
        "@LockOwner=N'Transaction', @LockTimeout=15000; IF @r < 0 THROW 51000, 'Audit log busy.', 1;";

    private readonly IEncryptionService _encryption;
    private readonly ILogger<AuditChain> _logger;

    public AuditChain(IEncryptionService encryption, ILogger<AuditChain> logger)
    {
        _encryption = encryption;
        _logger = logger;
    }

    /// <summary>
    /// Saves the context's pending changes and these entries in one transaction: the caller's, or
    /// one of its own. Pending changes go first, so that the lock, which every audited request
    /// needs, is never held while waiting for another row.
    /// </summary>
    public async Task AppendAsync(AppDbContext db, IReadOnlyList<AuditLog> entries, CancellationToken ct = default)
    {
        await using var transaction = db.Database.CurrentTransaction == null
            ? await db.Database.BeginTransactionAsync(ct)
            : null;
        try
        {
            await db.SaveChangesAsync(ct);
            await db.Database.ExecuteSqlRawAsync(Lock, ct);

            var state = await ReadStateAsync(db, ct) ?? await StartAsync(db, ct);
            var key = _encryption.UnwrapDek(state.KeyEnc);
            try
            {
                var (id, hash) = (state.HeadId, state.HeadHash);
                if (!Matches(Sign(key, "head", id, hash), state.HeadMac))
                {
                    // Never sign over tampering. Linking to nothing keeps the vault working and
                    // leaves a break that verification will always find.
                    _logger.LogCritical("The end of the audit log was changed outside SecureVault");
                    hash = RandomNumberGenerator.GetBytes(HashSize);
                }

                foreach (var entry in entries)
                {
                    hash = entry.Hash = Hash(key, hash, (int)entry.Action, entry.ActorUserId, entry.ActorUsername,
                        entry.TargetType, entry.TargetId, entry.IpAddress,
                        entry.Detail == null ? null : JsonSerializer.Serialize(entry.Detail), entry.EventTime);
                    db.AuditLogs.Add(entry);
                    await db.SaveChangesAsync(ct);  // One at a time, so ids follow the chain
                    id = entry.Id;
                    db.Entry(entry).State = EntityState.Detached;
                }

                var mac = Sign(key, "head", id, hash);
                await db.AuditChainStates.ExecuteUpdateAsync(s => s
                    .SetProperty(x => x.HeadId, id)
                    .SetProperty(x => x.HeadHash, hash)
                    .SetProperty(x => x.HeadMac, mac), ct);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }

            if (transaction != null) await transaction.CommitAsync(ct);
        }
        catch
        {
            // The rollback undid changes the context believes are saved
            db.ChangeTracker.Clear();
            throw;
        }
    }

    /// <summary>Checks every entry. Does not block the vault while it runs.</summary>
    public async Task<AuditChainResult> VerifyAsync(AppDbContext db, CancellationToken ct = default)
    {
        var state = await ReadStateAsync(db, ct);
        var result = await VerifyOnceAsync(db, state, ct);
        if (result.Valid) return result;

        // Retention may have removed old entries during the check
        var latest = await ReadStateAsync(db, ct);
        return latest?.AnchorId == state?.AnchorId ? result : await VerifyOnceAsync(db, latest, ct);
    }

    private async Task<AuditChainResult> VerifyOnceAsync(AppDbContext db, AuditChainState? state, CancellationToken ct)
    {
        long count = 0, unprotected = 0;
        DateTimeOffset? since = null;
        AuditChainResult Fail(string problem, long? id = null) => new(false, count, unprotected, since, id, problem);

        if (state == null)
            return await db.AuditLogs.AnyAsync(ct)
                ? Fail("The record that protects the log is missing.")
                : new(true, 0, 0, null, null, null);

        unprotected = await db.AuditLogs.LongCountAsync(a => a.Id <= state.AnchorId, ct);
        if (await db.AuditLogs.AnyAsync(a => a.Id <= state.AnchorId && a.Hash != null, ct))
            return Fail("Protection was restarted, or removed entries were put back.");

        byte[] key;
        try
        {
            key = _encryption.UnwrapDek(state.KeyEnc);
        }
        catch (CryptographicException)
        {
            return Fail("The signing key does not match this vault's master key.");
        }

        try
        {
            if (!Matches(Sign(key, "anchor", state.AnchorId, state.AnchorHash), state.AnchorMac))
                return Fail("The start of the log was changed.");
            if (!Matches(Sign(key, "head", state.HeadId, state.HeadHash), state.HeadMac))
                return Fail("The end of the log was changed.");

            var (lastId, hash) = (state.AnchorId, state.AnchorHash);
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                await using var command = Command(db,
                    "SELECT id, action, actor_user_id, actor_username, target_type, target_id, ip_address, detail, " +
                    "event_time, hash FROM audit_log WHERE id > @from AND id <= @to ORDER BY id",
                    ("@from", state.AnchorId), ("@to", state.HeadId));
                await using var row = await command.ExecuteReaderAsync(ct);
                while (await row.ReadAsync(ct))
                {
                    var id = row.GetInt64(0);
                    var time = row.GetFieldValue<DateTimeOffset>(8);
                    since ??= time;
                    hash = Hash(key, hash, row.GetInt32(1), Value<Guid>(row, 2), Text(row, 3), Text(row, 4),
                        Value<Guid>(row, 5), Text(row, 6), Text(row, 7), time);
                    if (row.IsDBNull(9) || !Matches(hash, row.GetFieldValue<byte[]>(9)))
                        return Fail("This entry was changed, or one before it was added or removed.", id);
                    lastId = id;
                    count++;
                }
            }
            finally
            {
                await db.Database.CloseConnectionAsync();
            }

            if (lastId != state.HeadId || !Matches(hash, state.HeadHash))
                return Fail("The newest entries were removed.", lastId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        // Entries added after the head without going through the application
        await using (db.Database.CurrentTransaction == null ? await db.Database.BeginTransactionAsync(ct) : null)
        {
            await db.Database.ExecuteSqlRawAsync(Lock, ct);
            var extra = await db.AuditLogs
                .Where(a => a.Id > db.AuditChainStates.Max(s => s.HeadId))
                .OrderBy(a => a.Id).Select(a => (long?)a.Id).FirstOrDefaultAsync(ct);
            if (extra != null) return Fail("This entry was not written by SecureVault.", extra);
        }

        return new(true, count, unprotected, since, null, null);
    }

    /// <summary>
    /// Removes entries older than <paramref name="days"/> and moves the anchor to match. Refuses if
    /// the log does not verify, since that would destroy evidence. Returns the number removed.
    /// </summary>
    public async Task<int> TrimAsync(AppDbContext db, int days, CancellationToken ct = default)
    {
        var check = await VerifyAsync(db, ct);
        if (!check.Valid)
            throw new InvalidOperationException($"Audit log not trimmed, because it failed verification: {check.Problem}");

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.Database.ExecuteSqlRawAsync(Lock, ct);
        var state = await ReadStateAsync(db, ct);
        if (state == null) return 0;

        // Everything before the oldest entry to keep
        await using var find = Command(db, """
            SELECT TOP 1 id, hash FROM audit_log WHERE id < ISNULL(
                (SELECT MIN(id) FROM audit_log WHERE event_time >= DATEADD(DAY, -@days, SYSDATETIMEOFFSET())),
                9223372036854775807)
            ORDER BY id DESC
            """, ("@days", days));
        long through;
        byte[]? hash;
        await using (var row = await find.ExecuteReaderAsync(ct))
        {
            if (!await row.ReadAsync(ct)) return 0;
            through = row.GetInt64(0);
            hash = row.IsDBNull(1) ? null : row.GetFieldValue<byte[]>(1);
        }

        // The application may not delete from audit_log. This procedure may, but only entries
        // more than a year old, whatever it is asked.
        await using var trim = Command(db, "EXEC dbo.trim_audit_log @through_id", ("@through_id", through));
        trim.CommandTimeout = 600;
        var removed = Convert.ToInt32(await trim.ExecuteScalarAsync(ct));

        if (through > state.AnchorId && hash != null)
        {
            var key = _encryption.UnwrapDek(state.KeyEnc);
            try
            {
                var mac = Sign(key, "anchor", through, hash);
                await db.AuditChainStates.ExecuteUpdateAsync(s => s
                    .SetProperty(x => x.AnchorId, through)
                    .SetProperty(x => x.AnchorHash, hash)
                    .SetProperty(x => x.AnchorMac, mac), ct);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        await AppendAsync(db, [new AuditLog
        {
            Action = Core.Enums.AuditAction.SystemAuditTrimmed,
            ActorUsername = "system",
            Detail = new() { ["removed"] = removed, ["through_id"] = through },
            EventTime = DateTimeOffset.UtcNow
        }], ct);
        await transaction.CommitAsync(ct);
        return removed;
    }

    private async Task<AuditChainState> StartAsync(AppDbContext db, CancellationToken ct)
    {
        var key = RandomNumberGenerator.GetBytes(HashSize);
        try
        {
            var last = await db.AuditLogs.MaxAsync(a => (long?)a.Id, ct) ?? 0;
            var hash = RandomNumberGenerator.GetBytes(HashSize);
            var state = new AuditChainState
            {
                KeyEnc = _encryption.WrapDek(key),
                AnchorId = last,
                AnchorHash = hash,
                AnchorMac = Sign(key, "anchor", last, hash),
                HeadId = last,
                HeadHash = hash,
                HeadMac = Sign(key, "head", last, hash)
            };
            db.AuditChainStates.Add(state);
            await db.SaveChangesAsync(ct);
            db.Entry(state).State = EntityState.Detached;
            return state;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static Task<AuditChainState?> ReadStateAsync(AppDbContext db, CancellationToken ct) =>
        db.AuditChainStates.AsNoTracking().SingleOrDefaultAsync(ct);

    private static byte[] Hash(byte[] key, byte[] previous, int action, Guid? actorId, string? actor,
        string? targetType, Guid? targetId, string? ip, string? detail, DateTimeOffset time)
    {
        // Every field is length-prefixed or fixed-size, so no two different entries encode alike.
        // The lenient UTF-8 encoder accepts anything someone might type as a username.
        using var buffer = new MemoryStream();
        using (var writer = new BinaryWriter(buffer, new UTF8Encoding(false), leaveOpen: true))
        {
            writer.Write(previous);
            writer.Write(action);
            writer.Write(time.UtcTicks);
            foreach (var field in new[] { actorId?.ToString(), actor, targetType, targetId?.ToString(), ip, detail })
            {
                writer.Write(field != null);
                writer.Write(field ?? "");
            }
        }
        return HMACSHA256.HashData(key, buffer.ToArray());
    }

    private static byte[] Sign(byte[] key, string purpose, long id, byte[] hash) =>
        HMACSHA256.HashData(key, Encoding.ASCII.GetBytes($"{purpose}:{id}:{Convert.ToHexString(hash)}"));

    private static bool Matches(byte[] a, byte[] b) => CryptographicOperations.FixedTimeEquals(a, b);

    private static DbCommand Command(AppDbContext db, string sql, params (string Name, object Value)[] parameters)
    {
        var command = db.Database.GetDbConnection().CreateCommand();
        command.CommandText = sql;
        command.Transaction = db.Database.CurrentTransaction?.GetDbTransaction();
        foreach (var (name, value) in parameters) command.Parameters.Add(new SqlParameter(name, value));
        return command;
    }

    private static T? Value<T>(DbDataReader row, int i) where T : struct => row.IsDBNull(i) ? null : row.GetFieldValue<T>(i);
    private static string? Text(DbDataReader row, int i) => row.IsDBNull(i) ? null : row.GetString(i);
}
