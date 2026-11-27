using System.Security.Cryptography;
using SshAuth.Core.Diagnostics;

namespace SshAuth.Core.Tests;

[Trait("Roadmap", "0.6")]
public class CryptoSelfTestTests
{
    [Fact]
    public void All_primitives_pass_on_this_platform()
    {
        var failures = CryptoSelfTest.Run().Where(r => r.Status == SelfTestStatus.Fail).ToList();
        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures.Select(f => $"{f.Name}: {f.Detail}")));
    }

    [Fact]
    [Trait("Roadmap", "1.8")]
    public void Selftest_runs_an_sshsig_round_trip_for_every_key_family()
    {
        var sshsig = CryptoSelfTest.Run().Where(r => r.Name.StartsWith("sshsig ", StringComparison.Ordinal)).ToList();

        Assert.Equal(["sshsig ecdsa-sha2-nistp256", "sshsig ecdsa-sha2-nistp521", "sshsig rsa-sha2-512", "sshsig ssh-ed25519"], sshsig.Select(r => r.Name).Order());
        Assert.All(sshsig, r => Assert.Equal(SelfTestStatus.Pass, r.Status));
    }

    [Fact]
    public void Only_chacha20_may_be_unsupported()
    {
        var unsupported = CryptoSelfTest.Run().Where(r => r.Status == SelfTestStatus.Unsupported).Select(r => r.Name);

        var collection = unsupported as string[] ?? [.. unsupported];
        Assert.All(collection, name => Assert.Equal("chacha20-poly1305", name));
        if (ChaCha20Poly1305.IsSupported)
        {
            Assert.Empty(collection);
        }
    }
}
