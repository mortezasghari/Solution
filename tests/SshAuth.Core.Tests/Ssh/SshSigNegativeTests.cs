using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Ssh;

/// <summary>
/// Tampered variants of the ssh-keygen vectors, and hand-built containers, must all fail with the
/// specific reason from protocol.md §1.3.
/// </summary>
[Trait("Roadmap", "1.6")]
public class SshSigNegativeTests
{
    private const string Ns = "sshpoc-request-v1";

    private static (SshSigContainer Container, byte[] Message, SshPublicKey Key) Vector(string keyName)
    {
        var vector = VectorSet.Manifest.Signatures.Single(s =>
            s.Key == keyName && s.Message == "messages/canonical-request" && s.Namespace == Ns && s.HashAlgorithm == SshSig.HashSha512);
        return (
            SshSigContainer.Parse(SshSig.Dearmor(VectorSet.ReadText(vector.Signature))),
            VectorSet.Read(vector.Message),
            SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key(keyName).Public)));
    }

    private static SshSigContainer With(SshSigContainer c, uint? version = null, string? ns = null, string? hash = null, SshSignature? signature = null, byte[]? publicKey = null, byte[]? reserved = null) =>
        new(publicKey ?? c.PublicKeyBlob, ns ?? c.Namespace, hash ?? c.HashAlgorithm, signature ?? c.Signature, version ?? c.Version, reserved ?? c.Reserved);

    private static void AssertError(SshSigError expected, SshSigVerification actual) => Assert.True(actual.Error == expected, $"expected {expected}, got {actual}");

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Wrong_expected_namespace(string keyName)
    {
        var (c, message, key) = Vector(keyName);
        AssertError(SshSigError.NamespaceMismatch, SshSig.Verify(c, message, "sshpoc-host-v1", key));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Namespace_relabelled_in_container(string keyName)
    {
        // Claiming another namespace changes the signed data, so the signature no longer matches.
        var (c, message, key) = Vector(keyName);
        AssertError(SshSigError.BadSignature, SshSig.Verify(With(c, ns: "sshpoc-host-v1"), message, "sshpoc-host-v1", key));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Tampered_message(string keyName)
    {
        var (c, message, key) = Vector(keyName);
        message[^1] ^= 0x01;
        AssertError(SshSigError.BadSignature, SshSig.Verify(c, message, Ns, key));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Message_with_crlf_instead_of_lf(string keyName)
    {
        var (c, message, key) = Vector(keyName);
        var crlf = System.Text.Encoding.UTF8.GetBytes(System.Text.Encoding.UTF8.GetString(message).Replace("\n", "\r\n", StringComparison.Ordinal));
        AssertError(SshSigError.BadSignature, SshSig.Verify(c, crlf, Ns, key));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Hash_algorithm_relabelled(string keyName)
    {
        var (c, message, key) = Vector(keyName);
        AssertError(SshSigError.BadSignature, SshSig.Verify(With(c, hash: SshSig.HashSha256), message, Ns, key));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Trusted_key_is_a_different_key(string keyName)
    {
        var (c, message, _) = Vector(keyName);
        var other = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key(keyName == "ed25519" ? "ecdsa-p256" : "ed25519").Public));
        AssertError(SshSigError.KeyMismatch, SshSig.Verify(c, message, Ns, other));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Embedded_key_substituted_with_the_trusted_key(string keyName)
    {
        // An attacker swaps in the victim's public key, keeping their own signature: rule 3 passes,
        // so the signature check itself has to catch it.
        // The victim key has the same type, so rule 4 (algorithm allowed) passes too.
        var (c, message, _) = Vector(keyName);
        var victimName = keyName switch
        {
            "rsa-2048" => "rsa-3072",
            "rsa-3072" => "rsa-2048",
            _ => keyName,
        };
        using var fresh = victimName == keyName ? TestKey.Create(keyName) : null;
        var victim = fresh?.PublicKey ?? SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key(victimName).Public));

        Assert.Equal(c.ParsePublicKey().KeyType, victim.KeyType);
        AssertError(SshSigError.BadSignature, SshSig.Verify(With(c, publicKey: victim.Blob.ToArray()), message, Ns, victim));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Flipped_signature_byte(string keyName)
    {
        var (c, message, key) = Vector(keyName);
        var bytes = c.Signature.Signature.ToArray();
        bytes[^1] ^= 0x01;
        AssertError(SshSigError.BadSignature, SshSig.Verify(With(c, signature: new SshSignature(c.Signature.Algorithm, bytes)), message, Ns, key));
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Truncated_signature(string keyName)
    {
        var (c, message, key) = Vector(keyName);
        var bytes = c.Signature.Signature[..^1].ToArray();
        AssertError(SshSigError.BadSignature, SshSig.Verify(With(c, signature: new SshSignature(c.Signature.Algorithm, bytes)), message, Ns, key));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(2u)]
    public void Unsupported_version(uint version)
    {
        var (c, message, key) = Vector("ed25519");
        AssertError(SshSigError.UnsupportedVersion, SshSig.Verify(With(c, version: version), message, Ns, key));
    }

    [Theory]
    [InlineData("sha1")]
    [InlineData("md5")]
    [InlineData("SHA512")]
    [InlineData("")]
    public void Unsupported_hash_algorithm(string hash)
    {
        var (c, message, key) = Vector("ed25519");
        AssertError(SshSigError.UnsupportedHashAlgorithm, SshSig.Verify(With(c, hash: hash), message, Ns, key));
    }

    [Fact]
    public void Non_empty_reserved_field_is_ignored_like_openssh()
    {
        var (c, message, key) = Vector("ed25519");
        Assert.True(SshSig.Verify(With(c, reserved: [1, 2, 3]), message, Ns, key).IsValid);
    }

    [Fact]
    public void Sha1_rsa_signature_is_rejected_even_when_mathematically_valid()
    {
        using var rsa = TestKey.Create("rsa-2048");
        var message = "hello"u8.ToArray();

        var sha1 = rsa.SignSshSig(message, Ns, algorithm: SshKeyTypes.Rsa);
        var sha256 = rsa.SignSshSig(message, Ns, algorithm: SshKeyTypes.RsaSha256);

        AssertError(SshSigError.AlgorithmNotAllowed, SshSig.Verify(sha1, message, Ns, rsa.PublicKey));
        Assert.True(SshSig.Verify(sha256, message, Ns, rsa.PublicKey).IsValid);
    }

    [Theory]
    [InlineData("ed25519", SshKeyTypes.RsaSha512)]
    [InlineData("ecdsa-p256", SshKeyTypes.EcdsaP384)]
    [InlineData("ecdsa-p384", SshKeyTypes.Ed25519)]
    [InlineData("rsa-2048", SshKeyTypes.Ed25519)]
    public void Signature_algorithm_must_match_key_type(string keyName, string algorithm)
    {
        var (c, message, key) = Vector(keyName);
        AssertError(SshSigError.AlgorithmNotAllowed, SshSig.Verify(With(c, signature: new SshSignature(algorithm, c.Signature.Signature)), message, Ns, key));
    }

    public static TheoryData<string> MalformedContainers()
    {
        var blob = SshSig.Dearmor(VectorSet.ReadText(VectorSet.Manifest.Signatures[0].Signature));
        var badMagic = (byte[])blob.Clone();
        badMagic[0] = (byte)'X';
        return
        [
            Convert.ToHexString(badMagic),
            Convert.ToHexString(blob.AsSpan(0, blob.Length - 1)),
            Convert.ToHexString([.. blob, 0x00]),
            Convert.ToHexString(blob.AsSpan(0, 10)),
            "",
        ];
    }

    [Theory]
    [MemberData(nameof(MalformedContainers))]
    public void Malformed_container(string blobHex)
    {
        var key = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key("ed25519").Public));
        AssertError(SshSigError.Malformed, SshSig.Verify(Convert.FromHexString(blobHex), "hello"u8, Ns, key));
    }

    [Theory]
    [InlineData("0000000100000001ff")] // r ok, s negative
    [InlineData("00000000000000020101")] // r = 0
    [InlineData("0000000101")] // s missing
    public void Malformed_ecdsa_signature_bytes_fail_cleanly(string sigHex)
    {
        var (c, message, key) = Vector("ecdsa-p256");
        AssertError(SshSigError.BadSignature, SshSig.Verify(With(c, signature: new SshSignature(c.Signature.Algorithm, Convert.FromHexString(sigHex))), message, Ns, key));
    }

    [Fact]
    public void Oversized_ecdsa_component_fails_cleanly()
    {
        var (c, message, key) = Vector("ecdsa-p256");
        var tooBig = new SshWriter().WriteMpint(new byte[33].Select(_ => (byte)0x7f).ToArray()).WriteMpint([1]).ToArray();
        AssertError(SshSigError.BadSignature, SshSig.Verify(With(c, signature: new SshSignature(c.Signature.Algorithm, tooBig)), message, Ns, key));
    }

    [Fact]
    public void Dearmor_rejects_garbage()
    {
        Assert.Throws<SshFormatException>(() => SshSig.Dearmor("not a signature"));
        Assert.Throws<SshFormatException>(() => SshSig.Dearmor("-----BEGIN SSH SIGNATURE-----\n!!!\n-----END SSH SIGNATURE-----"));
    }
}
