using SshAuth.Client.Commands;
using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Ssh;
using SshAuth.Core.Tests.Support;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Agent;

/// <summary>Roadmap 2.6: <c>sshpoc keys</c> and <c>sshpoc sign</c> output and exit codes.</summary>
[Trait("Roadmap", "2.6")]
public sealed class CliCommandTests : IDisposable
{
    private const string Ns = "sshpoc-request-v1";
    private static readonly byte[] Message = "message to sign"u8.ToArray();

    private readonly ShortTempDir _dir = new();

    public void Dispose() => _dir.Dispose();

    private static CancellationToken Ct => TestTimeout.Token;

    private static async Task<(int Exit, string Out, string Err)> KeysAsync(SshAuth.Agent.IAgentTransport? transport)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await KeysCommand.RunAsync(transport, stdout, stderr, Ct);
        return (exit, stdout.ToString(), stderr.ToString());
    }

    private static async Task<(int Exit, string Out, string Err)> SignAsync(SshAuth.Agent.IAgentTransport? transport, string? key = null, string? keyFile = null, string hash = SshSig.HashSha512)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await SignCommand.RunAsync(new SignCommand.SignRequest(Ns, key, keyFile, hash, Message), transport, stdout, stderr, Ct);
        return (exit, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public async Task Keys_lists_like_ssh_add_l()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"), TestKey.Create("ecdsa-p384"), TestKey.Create("rsa-2048"));

        var (exit, stdout, _) = await KeysAsync(agent.Transport);

        Assert.Equal(0, exit);
        Assert.Equal(
            [
                $"256 {agent.Keys[0].PublicKey.Fingerprint} fake-ed25519 (ED25519)",
                $"384 {agent.Keys[1].PublicKey.Fingerprint} fake-ecdsa-p384 (ECDSA)",
                $"2048 {agent.Keys[2].PublicKey.Fingerprint} fake-rsa-2048 (RSA)",
            ],
            stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public async Task Keys_with_one_key_and_an_unsupported_identity()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"));
        agent.ExtraIdentities.Add((new SshWriter().WriteUtf8("sk-ssh-ed25519@openssh.com").ToArray(), "yubikey"));

        var (exit, stdout, _) = await KeysAsync(agent.Transport);

        Assert.Equal(0, exit);
        var lines = stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("- sk-ssh-ed25519@openssh.com yubikey (unsupported:", lines[1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Keys_with_empty_agent_exits_1_like_ssh_add()
    {
        await using var agent = FakeAgent.With();

        var (exit, stdout, _) = await KeysAsync(agent.Transport);

        Assert.Equal(1, exit);
        Assert.Equal("The agent has no identities.", stdout.Trim());
    }

    [Fact]
    public async Task Keys_without_agent_exits_2()
    {
        var (exit, _, stderr) = await KeysAsync(null);

        Assert.Equal(2, exit);
        Assert.Contains("SSH_AUTH_SOCK", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Keys_with_unreachable_agent_exits_2()
    {
        var (exit, _, stderr) = await KeysAsync(new SshAuth.Agent.UnixSocketTransport(_dir.File("missing.sock")));

        Assert.Equal(2, exit);
        Assert.Contains("can't connect", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Keys_with_misbehaving_agent_exits_2()
    {
        await using var agent = FakeAgent.With();
        agent.Override = (_, _) => Convert.FromHexString("00000000");

        var (exit, _, stderr) = await KeysAsync(agent.Transport);

        Assert.Equal(2, exit);
        Assert.Contains("ssh-agent error", stderr, StringComparison.Ordinal);
    }

    private static void AssertValidSignature(string armored, SshPublicKey key, string hash = SshSig.HashSha512)
    {
        var container = SshSigContainer.Parse(SshSig.Dearmor(armored));
        Assert.Equal(hash, container.HashAlgorithm);
        Assert.True(SshSig.Verify(container, Message, Ns, key).IsValid);
    }

    [Fact]
    public async Task Sign_uses_the_only_agent_key_by_default()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"));

        var (exit, stdout, stderr) = await SignAsync(agent.Transport);

        Assert.True(exit == 0, stderr);
        AssertValidSignature(stdout, agent.Keys[0].PublicKey);
    }

    [Fact]
    public async Task Sign_picks_the_agent_key_by_fingerprint()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"), TestKey.Create("rsa-2048"));

        var (exit, stdout, stderr) = await SignAsync(agent.Transport, key: agent.Keys[1].PublicKey.Fingerprint, hash: SshSig.HashSha256);

        Assert.True(exit == 0, stderr);
        AssertValidSignature(stdout, agent.Keys[1].PublicKey, SshSig.HashSha256);
    }

    [Fact]
    public async Task Sign_with_several_agent_keys_and_no_choice_is_an_error()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"), TestKey.Create("ecdsa-p256"));

        var (exit, stdout, stderr) = await SignAsync(agent.Transport);

        Assert.Equal(1, exit);
        Assert.Empty(stdout);
        Assert.Contains("--key", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sign_with_unknown_fingerprint_is_an_error()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"));

        var (exit, _, stderr) = await SignAsync(agent.Transport, key: "SHA256:doesnotexist");

        Assert.Equal(1, exit);
        Assert.Contains("not in the agent", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sign_with_key_file_needs_no_agent()
    {
        var (exit, stdout, stderr) = await SignAsync(null, keyFile: _dir.PrivateKeyCopy("ecdsa-p521"));

        Assert.True(exit == 0, stderr);
        AssertValidSignature(stdout, SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key("ecdsa-p521").Public)));
    }

    [Fact]
    public async Task Sign_output_verifies_with_ssh_keygen()
    {
        var (exit, stdout, stderr) = await SignAsync(null, keyFile: _dir.PrivateKeyCopy("rsa-3072"));
        Assert.True(exit == 0, stderr);

        var result = await SshTools.VerifyWithSshKeygenAsync(_dir.Path, VectorSet.ReadText(VectorSet.Key("rsa-3072").Public).Trim(), Ns, Message, stdout);
        Assert.SkipWhen(result is null, "ssh-keygen not found");
        Assert.True(result!.Value.ExitCode == 0, result.Value.Output);
    }

    [Theory]
    [InlineData(null, null, "no ssh-agent configured")]
    [InlineData("SHA256:x", "file", "either --key or --key-file")]
    [InlineData(null, "missing-file", "not found")]
    public async Task Sign_argument_and_environment_errors(string? key, string? keyFile, string expected)
    {
        var (exit, stdout, stderr) = await SignAsync(null, key, keyFile is null ? null : _dir.File(keyFile));

        Assert.NotEqual(0, exit);
        Assert.Empty(stdout);
        Assert.Contains(expected, stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sign_rejects_unknown_hash()
    {
        var (exit, _, stderr) = await SignAsync(null, keyFile: _dir.PrivateKeyCopy("ed25519"), hash: "md5");

        Assert.Equal(2, exit);
        Assert.Contains("unsupported hash", stderr, StringComparison.Ordinal);
    }
}
