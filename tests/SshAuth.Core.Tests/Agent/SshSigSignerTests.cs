using SshAuth.Agent;
using SshAuth.KeyFile;
using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Support;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Agent;

/// <summary>Roadmap 2.1: SSHSIG from any signer verifies with our verifier and with ssh-keygen.</summary>
[Trait("Roadmap", "2.1")]
public sealed class SshSigSignerTests : IDisposable
{
    private const string Ns = "sshpoc-request-v1";
    private static readonly byte[] Message = "line1\r\nline2\nnul\0end"u8.ToArray();

    private readonly ShortTempDir _dir = new();

    public void Dispose() => _dir.Dispose();

    private async Task AssertValidEverywhereAsync(ISshSigner signer, string hash = SshSig.HashSha512)
    {
        var container = await signer.SignSshSigAsync(Ns, Message, hash, TestTimeout.Token);

        Assert.True(SshSig.Verify(container, Message, Ns, signer.PublicKey).IsValid);
        Assert.Equal(Ns, container.Namespace);
        Assert.Equal(hash, container.HashAlgorithm);
        Assert.Equal(signer.PublicKey, container.ParsePublicKey());
        if (signer.PublicKey is RsaPublicKey)
        {
            Assert.Equal(SshKeyTypes.RsaSha512, container.Signature.Algorithm);
        }

        var keygen = await SshTools.VerifyWithSshKeygenAsync(_dir.Path, signer.PublicKey.ToText(), Ns, Message, container.ToArmored());
        if (keygen is { } result)
        {
            Assert.True(result.ExitCode == 0, $"ssh-keygen rejected {signer.PublicKey}/{hash}: {result.Output}");
        }
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public async Task File_signer_output_verifies_for_every_key_type(string keyName)
    {
        using var signer = FileKeySigner.Load(_dir.PrivateKeyCopy(keyName));

        await AssertValidEverywhereAsync(signer, SshSig.HashSha512);
        await AssertValidEverywhereAsync(signer, SshSig.HashSha256);
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public async Task Real_agent_signer_output_verifies_for_every_key_type(string keyName)
    {
        await using var agent = await RealSshAgent.StartAsync(keyName);
        if (agent is null)
        {
            Assert.Skip("no OpenSSH ssh-agent on this platform (Windows is covered by the CI step \"Agent interop\")");
            return;
        }

        var client = new AgentClient(agent.Transport);
        var identity = Assert.Single(await client.ListIdentitiesAsync(TestTimeout.Token));

        await AssertValidEverywhereAsync(client.GetSigner(identity));
    }

    [Theory]
    [MemberData(nameof(Ssh.TestKey.NameData), MemberType = typeof(Ssh.TestKey))]
    public async Task Fake_agent_signer_output_verifies(string keyName)
    {
        await using var agent = FakeAgent.With(Ssh.TestKey.Create(keyName));
        var client = new AgentClient(agent.Transport);
        var identity = Assert.Single(await client.ListIdentitiesAsync(TestTimeout.Token));

        await AssertValidEverywhereAsync(client.GetSigner(identity));
    }

    [Fact]
    public async Task Signer_returning_a_bad_signature_is_caught_before_it_leaves_the_client()
    {
        using var real = Ssh.TestKey.Create("ed25519");
        var liar = new DelegatingSigner(real.PublicKey, data =>
        {
            var sig = real.Sign(data).Signature.ToArray();
            sig[0] ^= 1;
            return new SshSignature(SshKeyTypes.Ed25519, sig);
        });

        var ex = await Assert.ThrowsAsync<SignerException>(() => liar.SignSshSigAsync(Ns, Message, cancellationToken: TestTimeout.Token).AsTask());
        Assert.Contains("BadSignature", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Signer_that_signs_with_a_different_key_is_caught()
    {
        using var claimed = Ssh.TestKey.Create("ed25519");
        using var actual = Ssh.TestKey.Create("ed25519");
        var liar = new DelegatingSigner(claimed.PublicKey, data => actual.Sign(data));

        await Assert.ThrowsAsync<SignerException>(() => liar.SignSshSigAsync(Ns, Message, cancellationToken: TestTimeout.Token).AsTask());
    }

    private sealed class DelegatingSigner(SshPublicKey publicKey, Func<byte[], SshSignature> sign) : ISshSigner
    {
        public SshPublicKey PublicKey { get; } = publicKey;

        public ValueTask<SshSignature> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(sign(data.ToArray()));
    }
}
