using SshAuth.Agent;
using SshAuth.Core.Tests.Support;

namespace SshAuth.Core.Tests.Agent;

/// <summary>Roadmap 2.2: transport selection (protocol.md §2) and both transports carrying real traffic.</summary>
[Trait("Roadmap", "2.2")]
public class AgentTransportTests
{
    [Theory]
    [InlineData("/run/user/1000/agent.sock", false, "unix:/run/user/1000/agent.sock")]
    [InlineData("/run/user/1000/agent.sock", true, "unix:/run/user/1000/agent.sock")] // Git Bash on Windows
    [InlineData(null, true, @"pipe:\\.\pipe\openssh-ssh-agent")]
    [InlineData("", true, @"pipe:\\.\pipe\openssh-ssh-agent")]
    [InlineData("   ", true, @"pipe:\\.\pipe\openssh-ssh-agent")]
    public void Selects_like_openssh(string? sshAuthSock, bool isWindows, string expected)
    {
        Assert.Equal(expected, AgentTransports.Select(sshAuthSock, isWindows)!.Description);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void No_agent_configured_on_unix_without_ssh_auth_sock(string? sshAuthSock)
    {
        Assert.Null(AgentTransports.Select(sshAuthSock, isWindows: false));
    }

    [Fact]
    public async Task Missing_socket_is_agent_unavailable()
    {
        using var dir = new ShortTempDir();
        var transport = new UnixSocketTransport(dir.File("no-such.sock"));

        await Assert.ThrowsAsync<AgentUnavailableException>(() => transport.ConnectAsync(TestTimeout.Token).AsTask());
    }

    [Fact]
    public async Task Overlong_socket_path_is_agent_unavailable_not_a_crash()
    {
        var transport = new UnixSocketTransport("/" + new string('x', 200));

        var ex = await Assert.ThrowsAsync<AgentUnavailableException>(() => transport.ConnectAsync(TestTimeout.Token).AsTask());
        Assert.Contains("invalid ssh-agent socket path", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_pipe_is_agent_unavailable()
    {
        var transport = new NamedPipeTransport("sm" + Guid.NewGuid().ToString("N")[..8], connectTimeoutMs: 200);

        await Assert.ThrowsAsync<AgentUnavailableException>(() => transport.ConnectAsync(TestTimeout.Token).AsTask());
    }

    [Fact]
    public async Task Overlong_pipe_name_is_agent_unavailable_not_a_crash()
    {
        // Found on macOS CI: pipes become sockets under the (long) $TMPDIR there.
        var transport = new NamedPipeTransport(new string('p', 300), connectTimeoutMs: 200);

        await Assert.ThrowsAsync<AgentUnavailableException>(() => transport.ConnectAsync(TestTimeout.Token).AsTask());
    }

    [Fact]
    public async Task Unix_socket_carries_a_full_exchange()
    {
        await using var agent = FakeAgent.OnUnixSocket();
        agent.Keys.Add(Ssh.TestKey.Create("ed25519"));

        var identities = await new AgentClient(agent.Transport).ListIdentitiesAsync(TestTimeout.Token);

        Assert.StartsWith("unix:", agent.Transport.Description, StringComparison.Ordinal);
        Assert.Equal("fake-ed25519", Assert.Single(identities).Comment);
    }

    [Fact]
    public async Task Named_pipe_carries_a_full_exchange()
    {
        // The Windows OpenSSH agent's transport; .NET named pipes also work on Unix, so this runs everywhere.
        await using var agent = FakeAgent.OnNamedPipe();
        agent.Keys.Add(Ssh.TestKey.Create("ecdsa-p256"));
        var client = new AgentClient(agent.Transport);

        var identity = Assert.Single(await client.ListIdentitiesAsync(TestTimeout.Token));
        var signature = await client.SignAsync(identity.PublicKey!, "data"u8.ToArray(), TestTimeout.Token);

        Assert.StartsWith("pipe:", agent.Transport.Description, StringComparison.Ordinal);
        Assert.True(identity.PublicKey!.Verify("data"u8, signature));
    }
}
