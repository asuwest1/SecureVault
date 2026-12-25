using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureVault.Core.Entities;
using SecureVault.Core.Enums;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;
using SecureVault.Infrastructure.Services;

namespace SecureVault.Api.Controllers;

/// <param name="Content">The text of a CSV file, or of a KeePass 2 XML export.</param>
/// <param name="DryRun">Report what would happen without changing anything.</param>
public record ImportRequest([Required] string Content, Guid FolderId, bool DryRun = true);

/// <param name="Existing">Entries left alone because the folder already has one with that name and username.</param>
/// <param name="Skipped">Entries that can't be imported, and why.</param>
public record ImportResponse(
    int Secrets, int Existing, IReadOnlyList<string> NewFolders, IReadOnlyList<string> Skipped, IReadOnlyList<string> Warnings);

[ApiController]
[Route("api/v1/import")]
[Authorize(Policy = "SuperAdmin")]
public class ImportController : ControllerBase
{
    private const int MaxEntries = 5000;
    private const int MaxFolderDepth = 10;

    private readonly AppDbContext _db;
    private readonly IEncryptionService _encryption;
    private readonly IAuditService _audit;
    private readonly SecretNotes _notes;

    public ImportController(AppDbContext db, IEncryptionService encryption, IAuditService audit, SecretNotes notes)
    {
        _db = db;
        _encryption = encryption;
        _audit = audit;
        _notes = notes;
    }

    /// <summary>Imports everything in one transaction. Running it twice does not create duplicates.</summary>
    [HttpPost]
    public async Task<IActionResult> Import([FromBody] ImportRequest request, CancellationToken ct)
    {
        ImportFile file;
        try
        {
            file = ImportParser.Parse(request.Content);
        }
        catch (ImportFormatException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
        if (file.Entries.Count > MaxEntries)
            return BadRequest(new { error = $"The file has {file.Entries.Count} entries. Split it into files of up to {MaxEntries}." });

        var folders = await _db.Folders.AsNoTracking().ToListAsync(ct);
        var target = folders.FirstOrDefault(f => f.Id == request.FolderId);
        if (target == null) return NotFound(new { error = "Folder not found." });

        var children = folders.Where(f => f.ParentFolderId != null)
            .GroupBy(f => (f.ParentFolderId!.Value, f.Name.ToUpperInvariant()))
            .ToDictionary(g => g.Key, g => g.First());
        var existing = (await _db.Secrets.AsNoTracking().Select(s => new { s.FolderId, s.Name, s.Username }).ToListAsync(ct))
            .Select(s => Identity(s.FolderId, s.Name, s.Username)).ToHashSet();

        var now = DateTimeOffset.UtcNow;
        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var newFolders = new List<(Folder Folder, string Path)>();
        var secrets = new List<Secret>();
        var skipped = new List<string>();
        var duplicates = 0;

        foreach (var entry in file.Entries)
        {
            // An entry with only notes becomes a note
            var isNote = entry.Password.Length == 0 && entry.Notes != null;
            var (value, notes) = isNote ? (entry.Notes!, null) : (entry.Password, entry.Notes);
            var problem = Validate(entry, value, notes) ??
                (target.Depth + entry.Folder.Length > MaxFolderDepth ? $"folders can only be {MaxFolderDepth} levels deep" : null);
            if (problem != null)
            {
                skipped.Add($"{entry.Source}: {problem}");
                continue;
            }

            var folder = target;
            foreach (var name in entry.Folder)
            {
                var key = (folder.Id, name.ToUpperInvariant());
                if (!children.TryGetValue(key, out var child))
                {
                    child = new Folder
                    {
                        Id = Guid.NewGuid(), Name = name, ParentFolderId = folder.Id, Depth = folder.Depth + 1,
                        CreatedAt = now, UpdatedAt = now
                    };
                    children[key] = child;
                    var parentId = folder.Id;
                    var parentPath = newFolders.FirstOrDefault(f => f.Folder.Id == parentId).Path;
                    newFolders.Add((child, parentPath == null ? name : $"{parentPath} / {name}"));
                }
                folder = child;
            }

            if (!existing.Add(Identity(folder.Id, entry.Name, entry.Username)))
            {
                duplicates++;
                continue;
            }

            var secret = new Secret
            {
                Id = Guid.NewGuid(), Name = entry.Name, Username = entry.Username, Url = entry.Url, Tags = entry.Tags,
                Type = isNote ? SecretType.Note : SecretType.Password, FolderId = folder.Id,
                CreatedByUserId = userId, CreatedAt = now, UpdatedAt = now
            };
            if (!request.DryRun)
            {
                EncryptValue(secret, value);
                _notes.Set(secret, notes);
            }
            secrets.Add(secret);
        }

        if (!request.DryRun && secrets.Count > 0)
        {
            await using var transaction = await _db.Database.BeginTransactionAsync(ct);
            _db.Folders.AddRange(newFolders.Select(f => f.Folder));
            _db.Secrets.AddRange(secrets);
            await _db.SaveChangesAsync(ct);
            _db.ChangeTracker.Clear();
            await _audit.LogAsync(
                [.. newFolders.Select(f => Audit(AuditAction.FolderCreated, "Folder", f.Folder.Id, f.Folder.Name)),
                 .. secrets.Select(s => Audit(AuditAction.SecretImported, "Secret", s.Id, s.Name))], ct);
            await transaction.CommitAsync(ct);
        }

        return Ok(new ImportResponse(secrets.Count, duplicates,
            newFolders.Select(f => f.Path).ToList(), skipped, file.Warnings));

        AuditLog Audit(AuditAction action, string type, Guid id, string name) => new()
        {
            Action = action, ActorUserId = userId, ActorUsername = User.FindFirstValue(ClaimTypes.Name),
            TargetType = type, TargetId = id, IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            Detail = new() { ["name"] = name }, EventTime = now
        };
    }

    private static string? Validate(ImportEntry entry, string value, string? notes) =>
        entry.Name.Length == 0 ? "it has no name"
        : entry.Name.Length > 255 ? "the name is longer than 255 characters"
        : value.Length == 0 ? "it has no password or notes"
        : entry.Username?.Length > 255 ? "the username is longer than 255 characters"
        : entry.Url?.Length > 2048 ? "the URL is longer than 2,048 characters"
        : notes?.Length > 4096 ? "the notes are longer than 4,096 characters"
        : string.Join('\u001f', entry.Tags).Length > 2048 || entry.Tags.Any(t => t.Contains('\u001f')) ? "the tags are too long or not valid"
        : entry.Folder.Any(f => f.Length > 255) ? "a folder name is longer than 255 characters"
        : null;

    private static (Guid, string, string) Identity(Guid folderId, string name, string? username) =>
        (folderId, name.ToUpperInvariant(), (username ?? "").ToUpperInvariant());

    private void EncryptValue(Secret secret, string value)
    {
        var dek = _encryption.GenerateDek();
        var plaintext = Encoding.UTF8.GetBytes(value);
        try
        {
            (secret.ValueEnc, secret.Nonce) = _encryption.Encrypt(plaintext, dek);
            secret.DekEnc = _encryption.WrapDek(dek);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(dek);
        }
    }
}
