using System.Text;
using SshAuth.Core.Protocol;

namespace SshAuth.Core.Tests.Protocol;

/// <summary>Roadmap 3.3: the §4 challenge rules and signed message, which client and server share.</summary>
[Trait("Roadmap", "3.3")]
public class HostProofMessageTests
{
    [Fact]
    public void Message_is_four_lf_joined_lines_without_trailing_newline()
    {
        var message = HostProof.BuildMessage("127.0.0.1:5001", "CHAL", "CERT");

        Assert.Equal("sshpoc-host-v1\n127.0.0.1:5001\nCHAL\nCERT", Encoding.UTF8.GetString(message));
    }

    [Fact]
    public void New_challenges_are_valid_32_byte_and_distinct()
    {
        var challenges = Enumerable.Range(0, 50).Select(_ => HostProof.NewChallenge()).ToList();

        Assert.All(challenges, c => Assert.True(HostProof.IsValidChallenge(c), c));
        Assert.All(challenges, c => Assert.Equal(43, c.Length));
        Assert.Equal(challenges.Count, challenges.Distinct().Count());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]  // padding
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]    // 31 bytes
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] // 33 bytes
    [InlineData("+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]   // standard alphabet
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB")]   // non-canonical last character
    [InlineData("AAAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAA")]   // whitespace
    public void Malformed_challenges_are_rejected(string? challenge)
    {
        Assert.False(HostProof.IsValidChallenge(challenge));
    }

    [Fact]
    public void Certificate_hash_is_unpadded_base64_sha256()
    {
        // SHA-256("") = e3b0c442…; base64 without padding.
        Assert.Equal("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", TlsCertificateHash.Compute([]));
    }
}
