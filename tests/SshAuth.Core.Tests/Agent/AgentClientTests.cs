using SshAuth.Agent;
using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Ssh;
using SshAuth.Core.Tests.Support;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Agent;

/// <summary>Roadmap 2.3: the agent protocol client against a scriptable fake agent and a real OpenSSH agent.</summary>
[Trait("Roadmap", "2.3")]
public class AgentClientTests
{
    private static CancellationToken Ct => TestTimeout.Token;

    [Fact]
    public async Task Lists_identities_with_blobs_and_comments()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"), TestKey.Create("rsa-2048"));

        var identities = await new AgentClient(agent.Transport).ListIdentitiesAsync(Ct);

        Assert.Equal(["fake-ed25519", "fake-rsa-2048"], identities.Select(i => i.Comment));
        Assert.Equal(agent.Keys.Select(k => k.PublicKey), identities.Select(i => i.PublicKey));
        Assert.All(identities, i => Assert.True(i.IsSupported));
    }

    [Fact]
    public async Task Request_identities_frame_is_byte_exact()
    {
        await using var agent = FakeAgent.With();

        await new AgentClient(agent.Transport).ListIdentitiesAsync(Ct);

        Assert.Equal(Convert.FromHexString("000000010b"), Assert.Single(agent.RawRequests));
    }

    [Theory]
    [InlineData("rsa-2048", AgentProtocol.FlagRsaSha512)]
    [InlineData("ed25519", 0u)]
    [InlineData("ecdsa-p256", 0u)]
    public async Task Sign_request_frame_is_byte_exact_with_the_right_flags(string keyName, uint expectedFlags)
    {
        await using var agent = FakeAgent.With(TestKey.Create(keyName));
        var key = agent.Keys[0].PublicKey;
        byte[] data = [1, 2, 3];

        await new AgentClient(agent.Transport).SignAsync(key, data, Ct);

        var payload = new SshWriter().WriteString(key.Blob).WriteString(data).WriteUInt32(expectedFlags).ToArray();
        Assert.Equal(FakeAgent.Frame(AgentProtocol.SignRequest, payload), Assert.Single(agent.RawRequests));
    }

    [Theory]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public async Task Signatures_verify_for_every_key_type(string keyName)
    {
        await using var agent = FakeAgent.With(TestKey.Create(keyName));
        var key = agent.Keys[0].PublicKey;

        var signature = await new AgentClient(agent.Transport).SignAsync(key, "data"u8.ToArray(), Ct);

        Assert.True(key.Verify("data"u8, signature));
        Assert.True(key.IsSignatureAlgorithmAllowed(signature.Algorithm));
    }

    [Fact]
    public async Task Unsupported_identities_are_listed_but_not_usable()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"));
        var cert = new SshWriter().WriteUtf8("ssh-ed25519-cert-v01@openssh.com").WriteString(new byte[32]).ToArray();
        agent.ExtraIdentities.Add((cert, "my cert"));
        var client = new AgentClient(agent.Transport);

        var identities = await client.ListIdentitiesAsync(Ct);

        var unsupported = identities.Single(i => !i.IsSupported);
        Assert.Equal("ssh-ed25519-cert-v01@openssh.com", unsupported.KeyType);
        Assert.Equal("my cert", unsupported.Comment);
        Assert.Contains("unsupported key type", unsupported.UnsupportedReason, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => client.GetSigner(unsupported));
    }

    [Theory]
    [InlineData(AgentProtocol.Failure)]
    [InlineData(AgentProtocol.LegacyFailure)]
    [InlineData(AgentProtocol.ComFailure)]
    public async Task Every_failure_code_becomes_agent_failure(byte failureType)
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"));
        agent.Override = (_, _) => FakeAgent.Frame(failureType, []);
        var client = new AgentClient(agent.Transport);

        await Assert.ThrowsAsync<AgentFailureException>(() => client.ListIdentitiesAsync(Ct));
        await Assert.ThrowsAsync<AgentFailureException>(() => client.SignAsync(agent.Keys[0].PublicKey, new byte[] { 1 }, Ct));
    }

    [Fact]
    public async Task Signing_with_a_key_the_agent_does_not_hold_is_agent_failure()
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"));
        using var other = TestKey.Create("ed25519");

        await Assert.ThrowsAsync<AgentFailureException>(() => new AgentClient(agent.Transport).SignAsync(other.PublicKey, new byte[] { 1 }, Ct));
    }

    [Fact]
    public async Task Sha1_rsa_reply_is_rejected_even_though_it_is_mathematically_valid()
    {
        await using var agent = FakeAgent.With(TestKey.Create("rsa-2048"));
        var rsa = agent.Keys[0];
        agent.Override = (type, payload) =>
        {
            var data = ReadSignData(payload);
            var sha1 = rsa.Sign(data, SshKeyTypes.Rsa);
            return FakeAgent.Frame(AgentProtocol.SignResponse, new SshWriter().WriteString(sha1.ToBlob()).ToArray());
        };

        var ex = await Assert.ThrowsAsync<AgentProtocolException>(() => new AgentClient(agent.Transport).SignAsync(rsa.PublicKey, new byte[] { 1 }, Ct));
        Assert.Contains("ssh-rsa", ex.Message, StringComparison.Ordinal);
    }

    public static TheoryData<string, string> MalformedReplies() => new()
    {
        // name, hex of the exact bytes the agent sends
        { "zero length", "00000000" },
        { "oversized length", "00040001" + "0c" },
        { "truncated length", "0000" },
        { "truncated body", "0000000a0c00000001" },
        { "unexpected type", Convert.ToHexString(FakeAgent.Frame(6, [])) },
        { "identities count too large", Convert.ToHexString(FakeAgent.Frame(AgentProtocol.IdentitiesAnswer, new SshWriter().WriteUInt32(100_000).ToArray())) },
        { "identities trailing bytes", Convert.ToHexString(FakeAgent.Frame(AgentProtocol.IdentitiesAnswer, new SshWriter().WriteUInt32(0).WriteByte(0).ToArray())) },
        { "identities truncated", Convert.ToHexString(FakeAgent.Frame(AgentProtocol.IdentitiesAnswer, new SshWriter().WriteUInt32(1).WriteUInt32(5).ToArray())) },
    };

    [Theory]
    [MemberData(nameof(MalformedReplies))]
    public async Task Malformed_replies_are_protocol_errors(string name, string replyHex)
    {
        await using var agent = FakeAgent.With();
        agent.Override = (_, _) => Convert.FromHexString(replyHex);

        var ex = await Assert.ThrowsAsync<AgentProtocolException>(() => new AgentClient(agent.Transport).ListIdentitiesAsync(Ct));
        Assert.False(string.IsNullOrEmpty(ex.Message), name);
    }

    [Theory]
    [InlineData("00000001ff")] // signature blob truncated
    [InlineData("")] // no signature blob at all
    public async Task Malformed_sign_response_is_a_protocol_error(string payloadHex)
    {
        await using var agent = FakeAgent.With(TestKey.Create("ed25519"));
        agent.Override = (_, _) => FakeAgent.Frame(AgentProtocol.SignResponse, Convert.FromHexString(payloadHex));

        await Assert.ThrowsAsync<AgentProtocolException>(() => new AgentClient(agent.Transport).SignAsync(agent.Keys[0].PublicKey, new byte[] { 1 }, Ct));
    }

    [Fact]
    public async Task Agent_closing_the_connection_is_a_protocol_error()
    {
        await using var agent = FakeAgent.With();
        agent.Override = (_, _) => [];

        await Assert.ThrowsAsync<AgentProtocolException>(() => new AgentClient(agent.Transport).ListIdentitiesAsync(Ct));
    }

    [Fact]
    public async Task Real_ssh_agent_lists_and_signs_with_every_vector_key()
    {
        var names = VectorSet.Manifest.Keys.Select(k => k.Name).ToArray();
        await using var agent = await RealSshAgent.StartAsync(names);
        if (agent is null)
        {
            Assert.Skip("no OpenSSH ssh-agent on this platform (Windows is covered by the CI step \"Agent interop\")");
            return;
        }

        var client = new AgentClient(agent.Transport);
        var identities = await client.ListIdentitiesAsync(Ct);

        Assert.Equal(VectorSet.Manifest.Keys.Select(k => k.Fingerprint).Order(), identities.Select(i => i.PublicKey!.Fingerprint).Order());
        foreach (var identity in identities)
        {
            var signature = await client.SignAsync(identity.PublicKey!, "data"u8.ToArray(), Ct);
            Assert.True(identity.PublicKey!.Verify("data"u8, signature), $"{identity.Comment}: {signature.Algorithm}");
            if (identity.PublicKey is RsaPublicKey)
            {
                Assert.Equal(SshKeyTypes.RsaSha512, signature.Algorithm);
            }
        }
    }

    private static byte[] ReadSignData(byte[] payload)
    {
        var reader = new SshReader(payload);
        reader.ReadString();
        return reader.ReadString().ToArray();
    }
}
