using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Entities;
using SecureVault.Core.Enums;
using SecureVault.Infrastructure.Services;
using Xunit;

namespace SecureVault.Tests.Unit;

public class SyslogForwarderTests
{
    private readonly TestLogger _logger = new();

    [Fact]
    public async Task EntriesDuringAnOutage_ArriveInOrder_WhenTheServerIsBack()
    {
        var port = FreePort();
        using var forwarder = Create(port, ("UseTls", "false"));
        for (var i = 1; i <= 20; i++) forwarder.Forward(Entry(i));
        await WaitForAsync(() => _logger.Has(LogLevel.Warning, "is unavailable"));

        using var server = new TcpListener(IPAddress.Loopback, port);
        server.Start();
        using var client = await server.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(15));
        (await ReadIdsAsync(client.GetStream(), 20)).Should().Equal(Enumerable.Range(1, 20));
    }

    [Fact]
    public async Task ServerRestart_LosesNothing()
    {
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        using var forwarder = Create(((IPEndPoint)server.LocalEndpoint).Port, ("UseTls", "false"));

        forwarder.Forward(Entry(1));
        using (var first = await server.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(15)))
            (await ReadIdsAsync(first.GetStream(), 1)).Should().Equal(1);
        await Task.Delay(300);  // The close has to reach the forwarder

        forwarder.Forward(Entry(2));
        forwarder.Forward(Entry(3));
        using var second = await server.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(15));
        (await ReadIdsAsync(second.GetStream(), 2)).Should().Equal(2, 3);
    }

    [Fact]
    public async Task TooManyWaiting_DropsTheOldest_AndSaysHowMany()
    {
        var port = FreePort();
        using var forwarder = Create(port, ("UseTls", "false"));
        forwarder.Forward(Entry(1));
        await WaitForAsync(() => _logger.Has(LogLevel.Warning, "is unavailable"));  // Entry 1 is being retried
        for (var i = 2; i <= SyslogForwarder.Capacity + 6; i++) forwarder.Forward(Entry(i));
        _logger.Has(LogLevel.Error, "starting with entry 2").Should().BeTrue();

        using var server = new TcpListener(IPAddress.Loopback, port);
        server.Start();
        using var client = await server.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(15));
        (await ReadIdsAsync(client.GetStream(), SyslogForwarder.Capacity + 1))
            .Should().Equal(Enumerable.Range(7, SyslogForwarder.Capacity).Prepend(1));
        await WaitForAsync(() => _logger.Has(LogLevel.Error, "but 5 audit entries were dropped"));
    }

    [Fact]
    public async Task StoppingDuringAnOutage_SaysHowManyWereNotForwarded()
    {
        var forwarder = Create(FreePort(), ("UseTls", "false"));
        for (var i = 1; i <= 3; i++) forwarder.Forward(Entry(i));
        await WaitForAsync(() => _logger.Has(LogLevel.Warning, "is unavailable"));
        forwarder.Dispose();
        _logger.Has(LogLevel.Error, "3 audit entries were not forwarded").Should().BeTrue();
    }

    [Fact]
    public async Task Udp_SendsOneEntryPerDatagram()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var forwarder = Create(((IPEndPoint)server.Client.LocalEndPoint!).Port, ("UseTls", "false"), ("Protocol", "udp"));
        forwarder.Forward(Entry(1));
        var datagram = await server.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Encoding.UTF8.GetString(datagram.Buffer).Should().StartWith("<134>1 ").And.Contain("\"id\":1,").And.EndWith("}");
    }

    [Theory]
    [InlineData("127.0.0.1", true, true)]
    [InlineData("127.0.0.1", false, false)]    // The CA is not in the system store
    [InlineData("other.example.com", true, false)]  // Right CA, wrong name
    public async Task Tls_WithAPrivateCa(string certificateName, bool configureCa, bool accepted)
    {
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));

        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=syslog", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(certificateName, out var address)) names.AddIpAddress(address);
        else names.AddDnsName(certificateName);
        request.CertificateExtensions.Add(names.Build());
        using var issued = request.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [1]);
        using var withKey = issued.CopyWithPrivateKey(key);
        using var certificate = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);

        var caFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllBytesAsync(caFile, ca.Export(X509ContentType.Cert));
            using var server = new TcpListener(IPAddress.Loopback, 0);
            server.Start();
            using var forwarder = Create(((IPEndPoint)server.LocalEndpoint).Port, ("CaCertificateFile", configureCa ? caFile : ""));
            forwarder.Forward(Entry(1));

            using var client = await server.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(15));
            await using var stream = new SslStream(client.GetStream());
            if (accepted)
            {
                await stream.AuthenticateAsServerAsync(certificate);
                (await ReadIdsAsync(stream, 1)).Should().Equal(1);
            }
            else
            {
                // With TLS 1.3 the server's side can finish before the client refuses
                try { await stream.AuthenticateAsServerAsync(certificate); }
                catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException) { }
                await WaitForAsync(() => _logger.Has(LogLevel.Warning, "is unavailable"));
            }
        }
        finally
        {
            File.Delete(caFile);
        }
    }

    [Theory]
    [InlineData("udp", "true")]
    [InlineData("carrier-pigeon", "false")]
    public void WrongSettings_AreRefusedAtStartup(string protocol, string useTls)
    {
        var create = () => Create(514, ("Protocol", protocol), ("UseTls", useTls));
        create.Should().Throw<InvalidOperationException>();
    }

    private SyslogForwarder Create(int port, params (string Key, string Value)[] settings) =>
        new(new ConfigurationBuilder().AddInMemoryCollection(settings
                .Append(("Host", "127.0.0.1")).Append(("Port", port.ToString()))
                .Select(s => KeyValuePair.Create($"Syslog:{s.Item1}", (string?)s.Item2))).Build(),
            _logger);

    private static AuditLog Entry(int id) =>
        new() { Id = id, Action = AuditAction.AuthLogin, EventTime = DateTimeOffset.UtcNow };

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static async Task<List<int>> ReadIdsAsync(Stream stream, int count)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var reader = new StreamReader(stream, leaveOpen: true);
        var ids = new List<int>();
        while (ids.Count < count && await reader.ReadLineAsync(timeout.Token) is { } line)
            ids.Add(int.Parse(line.Split("\"id\":")[1].Split(',')[0]));
        return ids;
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        for (var i = 0; i < 150 && !condition(); i++) await Task.Delay(100);
        condition().Should().BeTrue();
    }

    private sealed class TestLogger : ILogger<SyslogForwarder>
    {
        private readonly List<(LogLevel Level, string Text)> _entries = [];

        public bool Has(LogLevel level, string text)
        {
            lock (_entries) return _entries.Any(e => e.Level == level && e.Text.Contains(text));
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            lock (_entries) _entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
