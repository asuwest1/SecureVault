using System.Globalization;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Novell.Directory.Ldap;
using SecureVault.Core.Interfaces;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// Active Directory client. A read-only service account finds the user and their groups;
/// the user's own password is then checked with a bind on a separate connection.
/// Always uses TLS and always validates the server's certificate and host name.
/// </summary>
public sealed class LdapService : ILdapService
{
    private const int TimeoutMs = 10_000;
    private const int AccountDisabledFlag = 0x2;            // userAccountControl ACCOUNTDISABLE
    private const string MemberInChain = "1.2.840.113556.1.4.1941";  // Resolves nested groups on the server
    private static readonly string[] UserAttributes =
        ["objectGUID", "sAMAccountName", "mail", "userAccountControl", "accountExpires"];

    private readonly string _host;
    private readonly int _port;
    private readonly string _baseDn;
    private readonly string _bindDn;
    private readonly string _bindPassword;
    private readonly string _userFilter;
    private readonly X509Certificate2? _trustedRoot;
    private readonly ILogger<LdapService> _logger;

    public LdapService(IConfiguration configuration, ILogger<LdapService> logger)
    {
        _logger = logger;
        _host = Required(configuration, "Host");
        _port = configuration.GetValue("Auth:Ldap:Port", 636);
        _baseDn = Required(configuration, "BaseDn");
        _bindDn = Required(configuration, "BindDn");
        _bindPassword = File.ReadAllText(Required(configuration, "BindPasswordFile")).TrimEnd('\r', '\n');
        if (_bindPassword.Length == 0)
            throw new InvalidOperationException("The file in Auth:Ldap:BindPasswordFile is empty.");

        var filter = configuration["Auth:Ldap:UserSearchFilter"];
        _userFilter = string.IsNullOrWhiteSpace(filter) ? "(sAMAccountName={0})" : filter;
        if (!_userFilter.Contains("{0}"))
            throw new InvalidOperationException("Auth:Ldap:UserSearchFilter must contain {0} for the username.");

        // Only needed if the directory's issuing CA is not already trusted by this server
        var caPath = configuration["Auth:Ldap:CaCertificateFile"];
        if (!string.IsNullOrWhiteSpace(caPath)) _trustedRoot = X509CertificateLoader.LoadCertificateFromFile(caPath);
    }

    public Task<DirectoryUser?> AuthenticateAsync(
        string username, string password, CancellationToken cancellationToken = default) =>
        RunAsync(() =>
        {
            // An empty password would be an anonymous bind, which the directory accepts
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) return null;

            using var service = ConnectAsService();
            var entry = FindUser(service, _userFilter.Replace("{0}", Escape(username)));
            if (entry == null) return null;

            using var user = Connect();
            try
            {
                user.Bind(LdapConnection.LdapV3, entry.Dn, password);
            }
            catch (LdapException ex) when (ex.ResultCode == LdapException.InvalidCredentials)
            {
                return null;
            }
            return ToDirectoryUser(service, entry);
        }, cancellationToken);

    public Task<DirectoryUser?> FindAsync(Guid directoryId, CancellationToken cancellationToken = default) =>
        RunAsync(() =>
        {
            using var service = ConnectAsService();
            var bytes = string.Concat(directoryId.ToByteArray().Select(b => $"\\{b:x2}"));
            var entry = FindUser(service, $"(objectGUID={bytes})");
            return entry == null ? null : ToDirectoryUser(service, entry);
        }, cancellationToken);

    public Task<bool> GroupExistsAsync(string groupName, CancellationToken cancellationToken = default) =>
        RunAsync(() =>
        {
            using var service = ConnectAsService();
            return Search(service, $"(&(objectClass=group)(sAMAccountName={Escape(groupName)}))", ["sAMAccountName"]).Count > 0;
        }, cancellationToken);

    private LdapEntry? FindUser(LdapConnection connection, string filter)
    {
        var entries = Search(connection, $"(&(objectCategory=person)(objectClass=user){filter})", UserAttributes);
        if (entries.Count > 1)
        {
            _logger.LogWarning("Directory search matched {Count} accounts for one user; refusing it", entries.Count);
            return null;
        }
        return entries.Count == 1 && IsUsable(entries[0]) ? entries[0] : null;
    }

    private static bool IsUsable(LdapEntry entry)
    {
        // Fail closed if the service account cannot read the account's status
        if (!int.TryParse(Value(entry, "userAccountControl"), CultureInfo.InvariantCulture, out var flags) ||
            (flags & AccountDisabledFlag) != 0)
            return false;

        // Windows file time; 0 and the maximum both mean "never"
        return !long.TryParse(Value(entry, "accountExpires"), CultureInfo.InvariantCulture, out var expires) ||
            expires is 0 or long.MaxValue ||
            expires > DateTime.UtcNow.ToFileTimeUtc();
    }

    private DirectoryUser ToDirectoryUser(LdapConnection connection, LdapEntry entry)
    {
        var groups = Search(connection,
                $"(&(objectClass=group)(member:{MemberInChain}:={Escape(entry.Dn)}))", ["sAMAccountName"])
            .Select(g => Value(g, "sAMAccountName"))
            .OfType<string>()
            .ToList();
        return new DirectoryUser(
            new Guid(entry.GetAttributeSet().GetAttribute("objectGUID").ByteValue),
            Value(entry, "sAMAccountName") ?? throw new InvalidDataException("Directory account has no sAMAccountName."),
            Value(entry, "mail"),
            groups);
    }

    private List<LdapEntry> Search(LdapConnection connection, string filter, string[] attributes)
    {
        var constraints = new LdapSearchConstraints { TimeLimit = TimeoutMs, ReferralFollowing = false };
        var results = connection.Search(_baseDn, LdapConnection.ScopeSub, filter, attributes, false, constraints);
        var entries = new List<LdapEntry>();
        while (results.HasMore())
        {
            try
            {
                entries.Add(results.Next());
            }
            catch (LdapReferralException)
            {
                // A search from the domain root also returns pointers to other partitions
            }
        }
        return entries;
    }

    private LdapConnection ConnectAsService()
    {
        var connection = Connect();
        try
        {
            connection.Bind(LdapConnection.LdapV3, _bindDn, _bindPassword);
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private LdapConnection Connect()
    {
        var options = new LdapConnectionOptions()
            .UseSsl()
            .ConfigureSslProtocols(SslProtocols.Tls12 | SslProtocols.Tls13)
            .ConfigureRemoteCertificateValidationCallback(ValidateCertificate);
        var connection = new LdapConnection(options) { ConnectionTimeout = TimeoutMs };
        try
        {
            connection.Connect(_host, _port);
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private bool ValidateCertificate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None) return true;
        // A configured root can only make up for an untrusted issuer, never a wrong host name
        if (_trustedRoot == null || certificate == null || errors != SslPolicyErrors.RemoteCertificateChainErrors)
            return false;

        using var custom = new X509Chain();
        custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        custom.ChainPolicy.CustomTrustStore.Add(_trustedRoot);
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (chain != null)
            foreach (var element in chain.ChainElements) custom.ChainPolicy.ExtraStore.Add(element.Certificate);
        using var server = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        return custom.Build(server);
    }

    /// <summary>The LDAP library is synchronous, so its calls run off the request thread.</summary>
    private async Task<T> RunAsync<T>(Func<T> action, CancellationToken cancellationToken)
    {
        try
        {
            return await Task.Run(action, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Directory request to {Host}:{Port} failed", _host, _port);
            throw new DirectoryUnavailableException(ex);
        }
    }

    private static string? Value(LdapEntry entry, string attribute)
    {
        var set = entry.GetAttributeSet();
        return set.ContainsKey(attribute) ? set.GetAttribute(attribute).StringValue : null;
    }

    private static string Required(IConfiguration configuration, string key) =>
        configuration[$"Auth:Ldap:{key}"] is { } value && !string.IsNullOrWhiteSpace(value)
            ? value
            : throw new InvalidOperationException($"Auth:Ldap:{key} is required when Auth:Mode is ldap.");

    /// <summary>Escapes a value for use in a search filter (RFC 4515).</summary>
    private static string Escape(string value)
    {
        var escaped = new StringBuilder(value.Length);
        foreach (var c in value)
            escaped.Append(c is '\\' or '*' or '(' or ')' or '\0' ? $"\\{(int)c:x2}" : c.ToString());
        return escaped.ToString();
    }
}
