using System.Security.Cryptography;
using SshAuth.Core.Diagnostics;

namespace SshAuth.Core.Tests;

public class CryptoSelfTestTests
{
    [Fact]
    public void All_primitives_pass_on_this_platform()
    {
        var failures = CryptoSelfTest.Run().Where(r => r.Status == SelfTestStatus.Fail).ToList();
        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures.Select(f => $"{f.Name}: {f.Detail}")));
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
