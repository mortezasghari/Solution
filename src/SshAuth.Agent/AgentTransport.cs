using System.IO.Pipes;
using System.Net.Sockets;

namespace SshAuth.Agent;

/// <summary>How to reach an ssh-agent. One connection is opened per agent operation.</summary>
public interface IAgentTransport
{
    /// <summary>Human-readable endpoint, e.g. <c>unix:/run/user/1000/ssh-agent.sock</c>.</summary>
    string Description { get; }

    ValueTask<Stream> ConnectAsync(CancellationToken cancellationToken = default);
}

/// <summary>Unix domain socket at <c>$SSH_AUTH_SOCK</c> (Linux, macOS, and Windows shells such as Git Bash).</summary>
public sealed class UnixSocketTransport(string path) : IAgentTransport
{
    public string Path { get; } = path;

    public string Description => "unix:" + Path;

    public async ValueTask<Stream> ConnectAsync(CancellationToken cancellationToken = default)
    {
        UnixDomainSocketEndPoint endPoint;
        try
        {
            endPoint = new UnixDomainSocketEndPoint(Path);
        }
        catch (ArgumentException ex)
        {
            // e.g. longer than the OS limit (108 bytes on Linux, 104 on macOS).
            throw new AgentUnavailableException($"invalid ssh-agent socket path {Description}: {ex.Message}", ex);
        }

        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(endPoint, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch (SocketException ex)
        {
            socket.Dispose();
            throw new AgentUnavailableException($"can't connect to ssh-agent at {Description}: {ex.Message}", ex);
        }
    }
}

/// <summary>Named pipe; on Windows the OpenSSH agent service listens on <c>\\.\pipe\openssh-ssh-agent</c>.</summary>
public sealed class NamedPipeTransport(string pipeName = NamedPipeTransport.OpenSshPipeName, int connectTimeoutMs = 2000) : IAgentTransport
{
    public const string OpenSshPipeName = "openssh-ssh-agent";

    public string PipeName { get; } = pipeName;

    public string Description => @"pipe:\\.\pipe\" + PipeName;

    public async ValueTask<Stream> ConnectAsync(CancellationToken cancellationToken = default)
    {
        var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync(connectTimeoutMs, cancellationToken).ConfigureAwait(false);
            return pipe;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            // ArgumentException: on Unix, .NET maps pipes to sockets under $TMPDIR, whose path can
            // exceed the socket path limit (macOS: 104 bytes).
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw new AgentUnavailableException($"can't connect to ssh-agent at {Description}: {ex.Message}", ex);
        }
    }
}

/// <summary>Picks the agent transport the way OpenSSH does on each platform (protocol.md §2).</summary>
public static class AgentTransports
{
    public const string SshAuthSockVariable = "SSH_AUTH_SOCK";

    /// <summary>
    /// 1. <c>SSH_AUTH_SOCK</c> set → Unix socket at that path (any OS).
    /// 2. Otherwise on Windows → the OpenSSH agent named pipe.
    /// 3. Otherwise → null: no agent configured.
    /// </summary>
    public static IAgentTransport? Select(string? sshAuthSock, bool isWindows)
    {
        if (!string.IsNullOrWhiteSpace(sshAuthSock))
        {
            return new UnixSocketTransport(sshAuthSock);
        }

        return isWindows ? new NamedPipeTransport() : null;
    }

    public static IAgentTransport? FromEnvironment() =>
        Select(Environment.GetEnvironmentVariable(SshAuthSockVariable), OperatingSystem.IsWindows());
}
