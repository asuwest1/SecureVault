using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using SecureVault.Core.Entities;

namespace SecureVault.Infrastructure.Services;

/// <summary>
/// RFC 5424 syslog forwarder over TLS (default), TCP or UDP. Never blocks the calling request.
/// PRI = facility 16 (local0) * 8 + severity 6 (informational) = 134.
/// <para>
/// Entries wait in memory and are sent in order. One that cannot be sent is retried until it
/// can, so an outage delays entries instead of losing them. They are lost only if more than
/// <see cref="Capacity"/> are waiting, or the service stops before the server is back; both are
/// logged, and the database still has them. Syslog has no acknowledgements, so entries written
/// just as a connection breaks can be lost without a trace, and over UDP any entry can.
/// </para>
/// </summary>
public class SyslogForwarder : IDisposable
{
    public const int Capacity = 10_000;

    private const int SyslogPri = 134;  // local0.info
    private static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(30);

    private readonly string? _host;
    private readonly int _port;
    private readonly bool _enabled;
    private readonly bool _useTls;
    private readonly bool _useUdp;
    private readonly X509Certificate2? _trustedRoot;
    private readonly ILogger<SyslogForwarder> _logger;
    private readonly Channel<AuditLog> _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task? _senderTask;
    private int _dropped;

    // Only the sender task uses these until it has ended
    private Socket? _socket;
    private Stream? _stream;
    private Task? _closed;

    public SyslogForwarder(IConfiguration configuration, ILogger<SyslogForwarder> logger)
    {
        _logger = logger;
        _host = configuration["Syslog:Host"];
        _port = configuration.GetValue("Syslog:Port", 514);
        _useTls = configuration.GetValue("Syslog:UseTls", true);
        _enabled = !string.IsNullOrEmpty(_host);

        // Bounded, so that a long outage cannot use up the memory
        _channel = Channel.CreateBounded<AuditLog>(new BoundedChannelOptions(Capacity)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true
        }, OnDropped);

        if (!_enabled) return;

        var protocol = configuration["Syslog:Protocol"];
        _useUdp = string.Equals(protocol, "udp", StringComparison.OrdinalIgnoreCase);
        if (!_useUdp && !string.IsNullOrWhiteSpace(protocol) &&
            !string.Equals(protocol, "tcp", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Syslog:Protocol must be tcp or udp.");
        if (_useUdp && _useTls)
            throw new InvalidOperationException("Syslog over UDP cannot be encrypted. Set Syslog:UseTls to false to accept that.");

        // Only needed if the syslog server's issuing CA is not already trusted by this server
        var caPath = configuration["Syslog:CaCertificateFile"];
        if (!string.IsNullOrWhiteSpace(caPath)) _trustedRoot = X509CertificateLoader.LoadCertificateFromFile(caPath);

        if (!_useTls)
        {
            _logger.LogWarning(
                "Syslog:UseTls is false — audit events will be forwarded in plaintext. " +
                "Enable TLS or ensure the syslog server is on a fully trusted private segment.");
        }

        _senderTask = Task.Run(() => ProcessQueueAsync(_cts.Token));
    }

    public void Forward(AuditLog entry)
    {
        if (!_enabled) return;

        // Never waits: when full, the oldest entry makes room
        _channel.Writer.TryWrite(entry);
    }

    private void OnDropped(AuditLog entry)
    {
        // Once per episode. The total follows when the queue has emptied.
        if (Interlocked.Increment(ref _dropped) == 1)
            _logger.LogError(
                "More than {Capacity} audit entries are waiting for the syslog server, so the oldest are being " +
                "dropped, starting with entry {Id}. They are still in the database.", Capacity, entry.Id);
    }

    private async Task ProcessQueueAsync(CancellationToken ct)
    {
        await foreach (var entry in _channel.Reader.ReadAllAsync(ct))
        {
            byte[] message;
            try
            {
                message = FormatSyslogMessage(entry);
            }
            catch (Exception ex)
            {
                // Retrying cannot help, and it must not hold up the rest
                _logger.LogError(ex, "Audit entry {Id} could not be formatted for syslog", entry.Id);
                continue;
            }

            await DeliverAsync(message, entry.Id, ct);

            if (_channel.Reader.Count == 0 && Interlocked.Exchange(ref _dropped, 0) is > 0 and var dropped)
                _logger.LogError(
                    "Syslog has caught up, but {Count} audit entries were dropped. They are still in the database.", dropped);
        }
    }

    /// <summary>Tries until the entry is sent. Only cancellation gives up.</summary>
    private async Task DeliverAsync(byte[] message, long entryId, CancellationToken ct)
    {
        var delay = TimeSpan.FromSeconds(1);
        for (var failed = false; ; failed = true)
        {
            try
            {
                await SendAsync(message, ct);
                if (failed) _logger.LogInformation("Syslog forwarding to {Host}:{Port} has resumed", _host, _port);
                return;
            }
            catch (SocketException ex) when (_useUdp && ex.SocketErrorCode == SocketError.MessageSize)
            {
                _logger.LogError(ex, "Audit entry {Id} is too long for syslog over UDP and was not forwarded", entryId);
                return;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                Disconnect();
                if (!failed)
                    _logger.LogWarning(ex, "Syslog server {Host}:{Port} is unavailable. Entries wait until it is back.", _host, _port);
            }
            await Task.Delay(delay, ct);
            delay = delay * 2 < MaxRetryDelay ? delay * 2 : MaxRetryDelay;
        }
    }

    private static byte[] FormatSyslogMessage(AuditLog entry)
    {
        var timestamp = entry.EventTime.ToString("o");
        var message = JsonSerializer.Serialize(new
        {
            id = entry.Id,
            hash = entry.Hash == null ? null : Convert.ToHexString(entry.Hash),
            action = entry.Action.ToString(),
            actor = entry.ActorUsername,
            actor_id = entry.ActorUserId,
            target_type = entry.TargetType,
            target_id = entry.TargetId,
            ip = entry.IpAddress,
            detail = entry.Detail
        });

        // RFC 5424 format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        var syslogMsg = $"<{SyslogPri}>1 {timestamp} - SecureVault - - - {message}\n";
        return Encoding.UTF8.GetBytes(syslogMsg);
    }

    private async Task SendAsync(byte[] message, CancellationToken ct)
    {
        // A server that accepts connections but stops reading must not hang the sender
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(SendTimeout);

        // Writing to a connection the server has closed succeeds, and the entry is gone
        if (_closed is { IsCompleted: true }) Disconnect();
        if (_socket == null) await ConnectAsync(timeout.Token);

        if (_stream != null) await _stream.WriteAsync(message, timeout.Token);
        else await _socket!.SendAsync(message.AsMemory(0, message.Length - 1), timeout.Token);  // A datagram needs no newline
    }

    private async Task ConnectAsync(CancellationToken ct)
    {
        _socket = _useUdp
            ? new Socket(SocketType.Dgram, ProtocolType.Udp)
            : new Socket(SocketType.Stream, ProtocolType.Tcp);
        await _socket.ConnectAsync(_host!, _port, ct);
        if (_useUdp) return;

        _stream = new NetworkStream(_socket, ownsSocket: true);
        if (_useTls)
        {
            var sslStream = new SslStream(_stream, leaveInnerStreamOpen: false);
            _stream = sslStream;
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = _host!,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            };
            if (_trustedRoot != null)
            {
                // The name in the certificate is still checked
                options.CertificateChainPolicy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    RevocationMode = X509RevocationMode.NoCheck
                };
                options.CertificateChainPolicy.CustomTrustStore.Add(_trustedRoot);
            }
            await sslStream.AuthenticateAsClientAsync(options, ct);
        }
        _closed = WaitForCloseAsync(_stream);
        _logger.LogInformation("Syslog {Protocol} connection established to {Host}:{Port}", _useTls ? "TLS" : "TCP", _host, _port);
    }

    /// <summary>Completes when the server closes the connection. Syslog servers send nothing back.</summary>
    private static async Task WaitForCloseAsync(Stream stream)
    {
        var buffer = new byte[256];
        try
        {
            while (await stream.ReadAsync(buffer) > 0) { }
        }
        catch (Exception)
        {
            // Broken or disposed: closed either way
        }
    }

    private void Disconnect()
    {
        _stream?.Dispose();
        _socket?.Dispose();
        _stream = null;
        _socket = null;
        _closed = null;
    }

    public void Dispose()
    {
        // Stop accepting entries, then give the sender a bounded time to empty the queue
        _channel.Writer.TryComplete();

        if (_senderTask != null)
        {
            try
            {
                if (!_senderTask.Wait(TimeSpan.FromSeconds(5)))
                {
                    _logger.LogError(
                        "Stopped while the syslog server was unavailable: {Count} audit entries were not forwarded. " +
                        "They are still in the database.", _channel.Reader.Count + 1);
                    _cts.Cancel();
                    _senderTask.Wait(TimeSpan.FromSeconds(1));
                }
            }
            catch (AggregateException ex) when (ex.InnerExceptions.All(e => e is OperationCanceledException))
            {
                // Cancelled just above
            }
            catch (AggregateException ex)
            {
                _logger.LogError(ex, "The syslog sender failed");
            }
        }

        _cts.Cancel();
        Disconnect();
        _trustedRoot?.Dispose();
        _cts.Dispose();
        GC.SuppressFinalize(this);
    }
}
