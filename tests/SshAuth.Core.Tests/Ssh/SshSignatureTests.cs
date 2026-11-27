using System.Security.Cryptography;
using SshAuth.Core.Ssh;

namespace SshAuth.Core.Tests.Ssh;

/// <summary>
/// Roadmap 1.5: per-key-type signature verification, including the edge cases that random signatures
/// almost never produce (short RSA signatures, ECDSA high-bit and leading-zero components).
/// </summary>
[Trait("Roadmap", "1.5")]
public class SshSignatureTests
{
    private static readonly byte[] Data = "data to sign"u8.ToArray();

    [Theory]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public void Valid_signature_verifies_and_tampered_data_does_not(string keyName)
    {
        using var key = TestKey.Create(keyName);
        var signature = key.Sign(Data);

        Assert.True(key.PublicKey.Verify(Data, signature));
        Assert.False(key.PublicKey.Verify("data to sigN"u8, signature));
    }

    [Theory]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public void Garbage_signature_bytes_return_false_without_throwing(string keyName)
    {
        using var key = TestKey.Create(keyName);

        foreach (var length in new[] { 0, 1, 31, 64, 65, 72, 255, 256, 257, 1024 })
        {
            var garbage = new SshSignature(key.DefaultAlgorithm, RandomNumberGenerator.GetBytes(length));
            Assert.False(key.PublicKey.Verify(Data, garbage), $"{length} random bytes verified");
        }
    }

    [Theory]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public void Disallowed_algorithm_returns_false_even_with_valid_bytes(string keyName)
    {
        using var key = TestKey.Create(keyName);
        var valid = key.Sign(Data);

        var relabelled = new SshSignature(keyName == "ed25519" ? SshKeyTypes.RsaSha512 : SshKeyTypes.Ed25519, valid.Signature);

        Assert.False(key.PublicKey.IsSignatureAlgorithmAllowed(relabelled.Algorithm));
        Assert.False(key.PublicKey.Verify(Data, relabelled));
    }

    [Fact]
    public void Signature_blob_round_trips_and_rejects_trailing_bytes()
    {
        var signature = new SshSignature(SshKeyTypes.Ed25519, new byte[64]);
        var blob = signature.ToBlob();

        var parsed = SshSignature.Parse(blob);
        Assert.Equal(signature.Algorithm, parsed.Algorithm);
        Assert.Equal(signature.Signature.ToArray(), parsed.Signature.ToArray());

        Assert.Throws<SshFormatException>(() => SshSignature.Parse([.. blob, 0]));
        Assert.Throws<SshFormatException>(() => SshSignature.Parse(new SshWriter().WriteUtf8("").WriteString(new byte[64]).ToArray()));
    }

    [Fact]
    public void Rsa_signature_shorter_than_modulus_is_left_padded_like_openssh()
    {
        // About 1 in 256 RSA signatures starts with a 0x00 byte. Some signers strip it; OpenSSH pads
        // it back, so we must too. Search for such a signature instead of hoping one turns up.
        using var key = TestKey.Create("rsa-2048");
        for (var i = 0; i < 20_000; i++)
        {
            var data = BitConverter.GetBytes(i);
            var signature = key.Sign(data);
            if (signature.Signature.Span[0] != 0)
            {
                continue;
            }

            var stripped = new SshSignature(signature.Algorithm, signature.Signature[1..]);
            Assert.True(key.PublicKey.Verify(data, signature), "full-length signature");
            Assert.True(key.PublicKey.Verify(data, stripped), "signature with the leading zero stripped");
            return;
        }

        Assert.Fail("no RSA signature with a leading zero byte in 20000 attempts");
    }

    [Fact]
    public void Rsa_signature_longer_than_modulus_is_rejected()
    {
        using var key = TestKey.Create("rsa-2048");
        var signature = key.Sign(Data);

        var padded = new SshSignature(signature.Algorithm, (byte[])[0, .. signature.Signature.Span]);

        Assert.False(key.PublicKey.Verify(Data, padded));
    }

    [Theory]
    [InlineData(SshKeyTypes.RsaSha256)]
    [InlineData(SshKeyTypes.RsaSha512)]
    public void Rsa_hash_must_match_the_declared_algorithm(string algorithm)
    {
        using var key = TestKey.Create("rsa-2048");
        var signature = key.Sign(Data, algorithm);
        var other = algorithm == SshKeyTypes.RsaSha256 ? SshKeyTypes.RsaSha512 : SshKeyTypes.RsaSha256;

        Assert.True(key.PublicKey.Verify(Data, signature));
        Assert.False(key.PublicKey.Verify(Data, new SshSignature(other, signature.Signature)));
    }

    [Fact]
    public void Ecdsa_component_with_high_bit_gets_a_sign_byte_and_round_trips()
    {
        var r = new byte[32];
        r[0] = 0x80;
        r[^1] = 1;
        var s = new byte[32];
        s[0] = 0x01;
        byte[] p1363 = [.. r, .. s];

        var ssh = EcdsaPublicKey.P1363ToSsh(p1363);

        var reader = new SshReader(ssh);
        Assert.Equal(33u, reader.ReadUInt32()); // 0x00 sign byte + 32 bytes
        Assert.Equal(p1363, EcdsaPublicKey.SshToP1363(ssh, 32));
    }

    [Fact]
    public void Ecdsa_component_with_leading_zeros_is_minimal_and_round_trips()
    {
        var r = new byte[32];
        r[^1] = 0x05; // r = 5: 31 leading zero bytes
        var s = new byte[32];
        s[2] = 0x7f;
        byte[] p1363 = [.. r, .. s];

        var ssh = EcdsaPublicKey.P1363ToSsh(p1363);

        var reader = new SshReader(ssh);
        Assert.Equal([0x05], reader.ReadMpint().ToArray());
        Assert.Equal(30, reader.ReadMpint().Length);
        Assert.Equal(p1363, EcdsaPublicKey.SshToP1363(ssh, 32));
    }

    [Theory]
    [InlineData(32)]
    [InlineData(48)]
    [InlineData(66)]
    public void Ecdsa_conversion_rejects_out_of_range_components(int fieldBytes)
    {
        var tooLong = Enumerable.Repeat((byte)0x7f, fieldBytes + 1).ToArray();
        Assert.Throws<SshFormatException>(() => EcdsaPublicKey.SshToP1363(new SshWriter().WriteMpint(tooLong).WriteMpint([1]).ToArray(), fieldBytes));
        Assert.Throws<SshFormatException>(() => EcdsaPublicKey.SshToP1363(new SshWriter().WriteMpint([]).WriteMpint([1]).ToArray(), fieldBytes));
        Assert.Throws<SshFormatException>(() => EcdsaPublicKey.SshToP1363(new SshWriter().WriteMpint([1]).ToArray(), fieldBytes));
    }

    [Fact]
    public void P1363_with_odd_length_is_an_argument_error()
    {
        Assert.Throws<ArgumentException>(() => EcdsaPublicKey.P1363ToSsh(new byte[63]));
        Assert.Throws<ArgumentException>(() => EcdsaPublicKey.P1363ToSsh([]));
    }

    [Fact]
    public void Ecdsa_verify_uses_the_curve_hash()
    {
        // P-384 must hash with SHA-384: a SHA-256 P1363 signature over the same data must not verify.
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var key = EcdsaPublicKey.FromParameters(ecdsa.ExportParameters(false));

        var sha384 = EcdsaPublicKey.P1363ToSsh(ecdsa.SignData(Data, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        var sha256 = EcdsaPublicKey.P1363ToSsh(ecdsa.SignData(Data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

        Assert.Equal(HashAlgorithmName.SHA384, key.HashAlgorithm);
        Assert.True(key.Verify(Data, new SshSignature(key.KeyType, sha384)));
        Assert.False(key.Verify(Data, new SshSignature(key.KeyType, sha256)));
    }
}
