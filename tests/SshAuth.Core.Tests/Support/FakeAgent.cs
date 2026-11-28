using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net.Sockets;
using SshAuth.Agent;
using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Ssh;

namespace SshAuth.Core.Tests.Support;

/// <summary>
/// An in-process ssh-agent speaking the real wire protocol over a Unix socket or a named pipe.
/// Behaves like OpenSSH's agent (including SHA-1 <c>ssh-rsa</c> when no RSA flag is sent), and can be
/// told to misbehave so the client's error handling can be tested.
/// </summary>
internal sealed class FakeAgent : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Task> _tasks = [];
    private readonly ShortTempDir? _dir;
    private readonly Socket? _listener;
    private readonly string? _pipeName;

    private FakeAgent(IAgentTransport transport, ShortTempDir? dir, Socket? listener, string? pipeName)
    {
        Transport = transport;
        _dir = dir;
        _listener = listener;
        _pipeName = pipeName;
    }

    public IAgentTransport Transport { get; }

    public List<TestKey> Keys { get; } = [];

    /// <summary>Extra identities to list verbatim (e.g. certificate blobs the client can't use).</summary>
    public List<(byte[] Blob, string Comment)> ExtraIdentities { get; } = [];

    /// <summary>Every request received: full frame bytes as sent by the client.</summary>
    public ConcurrentQueue<byte[]> RawRequests { get; } = new();

    /// <summary>When set and returning non-null, these exact bytes are sent instead of the normal reply.</summary>
    public Func<byte, byte[], byte[]?>? Override { get; set; }

    public static FakeAgent OnUnixSocket()
    {
        var dir = new ShortTempDir();
        var path = dir.File("agent.sock");
        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(16);
        var agent = new FakeAgent(new UnixSocketTransport(path), dir, listener, null);
        agent._tasks.Add(agent.AcceptSocketsAsync());
        return agent;
    }

    public static FakeAgent OnNamedPipe()
    {
        // Short: on Unix the pipe becomes a socket under $TMPDIR (long on macOS; limit 104 bytes).
        var name = "sp" + Guid.NewGuid().ToString("N")[..8];
        var agent = new FakeAgent(new NamedPipeTransport(name), null, null, name);
        agent._tasks.Add(agent.AcceptPipesAsync());
        return agent;
    }

    public static FakeAgent With(params TestKey[] keys)
    {
        var agent = OnUnixSocketOrPipe();
        agent.Keys.AddRange(keys);
        return agent;
    }

    /// <summary>Unix socket where supported (Linux, macOS, Windows 10+), named pipe as a fallback.</summary>
    public static FakeAgent OnUnixSocketOrPipe() => Socket.OSSupportsUnixDomainSockets ? OnUnixSocket() : OnNamedPipe();

    /// <summary>A frame with an explicit length field, to build malformed replies.</summary>
    public static byte[] Frame(byte type, ReadOnlySpan<byte> payload, uint? lengthOverride = null)
    {
        var frame = new byte[5 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame, lengthOverride ?? (uint)(1 + payload.Length));
        frame[4] = type;
        payload.CopyTo(frame.AsSpan(5));
        return frame;
    }

    private async Task AcceptSocketsAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await _listener!.AcceptAsync(_stop.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }

            _tasks.Add(ServeAsync(new NetworkStream(client, ownsSocket: true)));
        }
    }

    private async Task AcceptPipesAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            var server = new NamedPipeServerStream(_pipeName!, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            try
            {
                await server.WaitForConnectionAsync(_stop.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
            {
                await server.DisposeAsync();
                return;
            }

            _tasks.Add(ServeAsync(server));
        }
    }

    private async Task ServeAsync(Stream stream)
    {
        await using (stream)
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    var header = new byte[4];
                    var read = await stream.ReadAtLeastAsync(header, 4, throwOnEndOfStream: false, _stop.Token);
                    if (read < 4)
                    {
                        return;
                    }

                    var body = new byte[BinaryPrimitives.ReadUInt32BigEndian(header)];
                    await stream.ReadExactlyAsync(body, _stop.Token);
                    RawRequests.Enqueue([.. header, .. body]);

                    var overridden = Override?.Invoke(body[0], body[1..]);
                    await stream.WriteAsync(overridden ?? Respond(body[0], body[1..]), _stop.Token);
                    await stream.FlushAsync(_stop.Token);
                    if (overridden is not null)
                    {
                        // A scripted (possibly malformed or truncated) reply ends the connection, as a
                        // broken agent would; otherwise the client would wait for bytes that never come.
                        return;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or EndOfStreamException or ObjectDisposedException)
            {
                // Client went away or the agent is shutting down.
            }
        }
    }

    private byte[] Respond(byte type, byte[] payload)
    {
        switch (type)
        {
            case AgentProtocol.RequestIdentities:
                var answer = new SshWriter().WriteUInt32((uint)(Keys.Count + ExtraIdentities.Count));
                foreach (var key in Keys)
                {
                    answer.WriteString(key.PublicKey.Blob).WriteUtf8($"fake-{key.Name}");
                }

                foreach (var (blob, comment) in ExtraIdentities)
                {
                    answer.WriteString(blob).WriteUtf8(comment);
                }

                return Frame(AgentProtocol.IdentitiesAnswer, answer.ToArray());

            case AgentProtocol.SignRequest:
                var reader = new SshReader(payload);
                var keyBlob = reader.ReadString().ToArray();
                var data = reader.ReadString().ToArray();
                var flags = reader.ReadUInt32();
                var signer = Keys.FirstOrDefault(k => k.PublicKey.Blob.SequenceEqual(keyBlob));
                if (signer is null)
                {
                    return Frame(AgentProtocol.Failure, []);
                }

                // Like OpenSSH: without a flag, RSA keys sign with SHA-1 "ssh-rsa".
                var algorithm = signer.PublicKey is RsaPublicKey
                    ? (flags & AgentProtocol.FlagRsaSha512) != 0 ? SshKeyTypes.RsaSha512
                    : (flags & AgentProtocol.FlagRsaSha256) != 0 ? SshKeyTypes.RsaSha256
                    : SshKeyTypes.Rsa
                    : signer.DefaultAlgorithm;
                var signature = signer.Sign(data, algorithm);
                return Frame(AgentProtocol.SignResponse, new SshWriter().WriteString(signature.ToBlob()).ToArray());

            default:
                return Frame(AgentProtocol.Failure, []);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener?.Dispose();
        try
        {
            await Task.WhenAll(_tasks).WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
        }

        foreach (var key in Keys)
        {
            key.Dispose();
        }

        _dir?.Dispose();
        _stop.Dispose();
    }
}
