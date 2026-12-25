using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using CsvHelper;
using CsvHelper.Configuration;

namespace SecureVault.Infrastructure.Services;

/// <param name="Source">Where it was in the file, for messages: "line 12" or an entry's path.</param>
public record ImportEntry(
    string Source, string[] Folder, string Name, string? Username, string? Url, string Password, string? Notes, string[] Tags);

/// <param name="Warnings">Things in the file that will not be imported.</param>
public record ImportFile(IReadOnlyList<ImportEntry> Entries, IReadOnlyList<string> Warnings);

public class ImportFormatException(string message) : Exception(message);

/// <summary>Reads password exports: CSV with a header row, or KeePass 2 XML.</summary>
public static class ImportParser
{
    private static readonly Dictionary<string, string[]> Columns = new()
    {
        ["name"] = ["name", "title", "account"],
        ["username"] = ["username", "user name", "login", "login name", "login_username", "user"],
        ["password"] = ["password", "value", "login_password"],
        ["url"] = ["url", "website", "web site", "login_uri"],
        ["notes"] = ["notes", "comments", "extra", "note"],
        ["folder"] = ["folder", "group", "grouping"],
        ["tags"] = ["tags"],
    };

    public static ImportFile Parse(string content)
    {
        content = content.TrimStart('\uFEFF', ' ', '\r', '\n', '\t');
        return content.StartsWith('<') ? ParseKeePass(content) : ParseCsv(content);
    }

    private static ImportFile ParseCsv(string content)
    {
        using var csv = new CsvReader(new StringReader(content), new CsvConfiguration(CultureInfo.InvariantCulture)
        {
            DetectDelimiter = true,
            MissingFieldFound = null
        });
        try
        {
            if (!csv.Read() || !csv.ReadHeader() || csv.HeaderRecord is not { } header)
                throw new ImportFormatException("The file is empty.");

            var index = Columns.ToDictionary(c => c.Key, c => Array.FindIndex(header,
                h => c.Value.Contains(h.Trim(), StringComparer.OrdinalIgnoreCase)));
            foreach (var required in new[] { "name", "password" })
                if (index[required] < 0)
                    throw new ImportFormatException(
                        $"No \"{required}\" column found. The first line must name the columns, for example: name,username,password,url,notes,folder");

            var used = index.Values.ToHashSet();
            var ignored = header.Where((h, i) => !used.Contains(i) && h.Trim().Length > 0).ToList();
            var warnings = ignored.Count == 0 ? new List<string>() : [$"Columns not imported: {string.Join(", ", ignored)}."];

            var entries = new List<ImportEntry>();
            while (csv.Read())
            {
                string? Field(string name) => index[name] < 0 ? null : csv.GetField(index[name]);
                entries.Add(new($"line {csv.Parser.RawRow}",
                    Split(Field("folder"), '/', '\\'), Field("name")?.Trim() ?? "", Clean(Field("username")), Clean(Field("url")),
                    Field("password") ?? "", Clean(Field("notes")), Split(Field("tags"), ',', ';')));
            }
            return new(entries, warnings);
        }
        catch (CsvHelperException)
        {
            throw new ImportFormatException($"The file could not be read near line {csv.Parser.RawRow}. Check its quotes.");
        }
    }

    private static ImportFile ParseKeePass(string content)
    {
        XDocument document;
        try
        {
            // No DTDs, so no entity expansion or access to other files
            using var reader = XmlReader.Create(new StringReader(content),
                new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            document = XDocument.Load(reader);
        }
        catch (XmlException)
        {
            throw new ImportFormatException("The file is not valid XML.");
        }

        if (document.Root is not { Name.LocalName: "KeePassFile" } root || root.Element("Root")?.Element("Group") is not { } top)
            throw new ImportFormatException("This is not a KeePass 2 XML export.");

        var bin = root.Element("Meta")?.Element("RecycleBinUUID")?.Value;
        var entries = new List<ImportEntry>();
        var attachments = 0;

        void Read(XElement group, string[] path, int depth)
        {
            if (depth > 50) throw new ImportFormatException("Groups are nested too deeply.");
            foreach (var entry in group.Elements("Entry"))  // Not History, which nests older copies
            {
                var fields = new Dictionary<string, string>();
                foreach (var field in entry.Elements("String"))
                {
                    if (string.Equals(field.Element("Value")?.Attribute("Protected")?.Value, "True", StringComparison.OrdinalIgnoreCase))
                        throw new ImportFormatException("Passwords in this file are still encrypted. Export it from KeePass as \"KeePass XML (2.x)\".");
                    fields[field.Element("Key")?.Value ?? ""] = field.Element("Value")?.Value ?? "";
                }
                attachments += entry.Elements("Binary").Count();

                string? Take(string key) => fields.Remove(key, out var value) ? value : null;
                var (name, user, password, url, notes) = (Take("Title"), Take("UserName"), Take("Password"), Take("URL"), Take("Notes"));
                // Custom fields have no place of their own; notes are encrypted, so keep them there
                var extra = fields.Where(f => f.Value.Length > 0).Select(f => $"{f.Key}: {f.Value}");
                notes = string.Join("\n", new[] { Clean(notes) }.Concat(extra).Where(t => t != null));

                entries.Add(new(string.Join(" / ", path.Append(name is null or "" ? "(no title)" : name)), path,
                    name?.Trim() ?? "", Clean(user), Clean(url), password ?? "", Clean(notes), Split(entry.Element("Tags")?.Value, ',', ';')));
            }
            foreach (var child in group.Elements("Group"))
                if (bin == null || child.Element("UUID")?.Value != bin)
                    Read(child, [.. path, child.Element("Name")?.Value.Trim() is { Length: > 0 } n ? n : "Unnamed"], depth + 1);
        }

        Read(top, [], 0);
        return new(entries, attachments == 0 ? [] : [$"{attachments} attached files. Save them somewhere safe before deleting the KeePass file."]);
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string[] Split(string? value, params char[] separators) =>
        (value ?? "").Split(separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
