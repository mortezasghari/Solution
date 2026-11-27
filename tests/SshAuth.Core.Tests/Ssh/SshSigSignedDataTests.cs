using System.Security.Cryptography;
using SshAuth.Core.Ssh;

namespace SshAuth.Core.Tests.Ssh;

/// <summary>Roadmap 1.6: the exact bytes a signer signs, and the container built around them.</summary>
[Trait("Roadmap", "1.6")]
public class SshSigSignedDataTests
{
    [Fact]
    public void Signed_data_matches_protocol_sshsig_byte_for_byte()
    {
        var actual = SshSig.BuildSignedData("ns", SshSig.HashSha256, "abc"u8);

        // "SSHSIG" | string "ns" | string "" (reserved) | string "sha256" | string SHA256("abc")
        var expected = Convert.FromHexString(
            "535348534947" +
            "00000002" + "6e73" +
            "00000000" +
            "00000006" + "736861323536" +
            "00000020" + "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Sha512_signed_data_embeds_the_sha512_digest()
    {
        var message = RandomNumberGenerator.GetBytes(1000);

        var reader = new SshReader(SshSig.BuildSignedData("sshpoc-request-v1", SshSig.HashSha512, message));

        Assert.Equal("SSHSIG"u8.ToArray(), reader.ReadRaw(6).ToArray());
        Assert.Equal("sshpoc-request-v1", reader.ReadUtf8());
        Assert.True(reader.ReadString().IsEmpty);
        Assert.Equal("sha512", reader.ReadUtf8());
        Assert.Equal(SHA512.HashData(message), reader.ReadString().ToArray());
        reader.EnsureAtEnd();
    }

    [Theory]
    [InlineData("sha1")]
    [InlineData("SHA256")]
    [InlineData("")]
    public void Unknown_hash_algorithm_is_an_argument_error(string hash)
    {
        Assert.Throws<ArgumentException>(() => SshSig.BuildSignedData("ns", hash, "m"u8));
    }

    [Fact]
    public void Empty_namespace_is_an_argument_error()
    {
        Assert.Throws<ArgumentException>(() => SshSig.BuildSignedData("", SshSig.HashSha512, "m"u8));
    }

    [Theory]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public void Container_round_trips_through_blob_and_armor(string keyName)
    {
        using var key = TestKey.Create(keyName);
        var container = key.SignSshSig("message"u8, "sshpoc-request-v1");

        var fromBlob = SshSigContainer.Parse(container.ToBlob());
        var fromArmor = SshSigContainer.Parse(SshSig.Dearmor(container.ToArmored()));

        foreach (var parsed in new[] { fromBlob, fromArmor })
        {
            Assert.Equal(container.ToBlob(), parsed.ToBlob());
            Assert.Equal(key.PublicKey, parsed.ParsePublicKey());
            Assert.True(SshSig.Verify(parsed, "message"u8, "sshpoc-request-v1", key.PublicKey).IsValid);
        }
    }

    [Fact]
    public void Armor_wraps_at_70_columns_with_lf_and_trailing_newline()
    {
        using var key = TestKey.Create("rsa-2048");
        var armored = key.SignSshSig("m"u8, "ns").ToArmored();

        var lines = armored.Split('\n');
        Assert.Equal("-----BEGIN SSH SIGNATURE-----", lines[0]);
        Assert.Equal("-----END SSH SIGNATURE-----", lines[^2]);
        Assert.Equal("", lines[^1]);
        Assert.All(lines[1..^3], line => Assert.Equal(70, line.Length));
        Assert.InRange(lines[^3].Length, 1, 70);
        Assert.DoesNotContain('\r', armored);
    }

    [Fact]
    public void Verification_result_reports_reason_for_logs()
    {
        Assert.True(SshSigVerification.Valid.IsValid);
        Assert.Equal("None", SshSigVerification.Valid.ToString());
        Assert.Equal("NamespaceMismatch: x", new SshSigVerification(SshSigError.NamespaceMismatch, "x").ToString());
        Assert.False(new SshSigVerification(SshSigError.BadSignature).IsValid);
    }
}
