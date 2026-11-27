using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Ssh;

/// <summary>Every signature ssh-keygen produced (tests/vectors) must verify, and re-serialize byte-identically.</summary>
[Trait("Roadmap", "1.6")]
[Trait("Roadmap", "1.7")]
public class SshSigVectorTests
{
    private static (SshSigContainer Container, byte[] Message, SshPublicKey Key, SignatureVector Vector) Load(string path)
    {
        var vector = VectorSet.Signature(path);
        var container = SshSigContainer.Parse(SshSig.Dearmor(VectorSet.ReadText(vector.Signature)));
        var key = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key(vector.Key).Public));
        return (container, VectorSet.Read(vector.Message), key, vector);
    }

    [Theory]
    [MemberData(nameof(VectorSet.SignaturePaths), MemberType = typeof(VectorSet))]
    public void Ssh_keygen_signature_verifies(string path)
    {
        var (container, message, key, vector) = Load(path);

        var result = SshSig.Verify(container, message, vector.Namespace, key);

        Assert.True(result.IsValid, result.ToString());
        Assert.Equal(vector.Namespace, container.Namespace);
        Assert.Equal(vector.HashAlgorithm, container.HashAlgorithm);
        Assert.Equal(key, container.ParsePublicKey());
    }

    [Theory]
    [MemberData(nameof(VectorSet.SignaturePaths), MemberType = typeof(VectorSet))]
    public void Armor_round_trips_byte_for_byte(string path)
    {
        var armored = VectorSet.ReadText(VectorSet.Signature(path).Signature);

        var container = SshSigContainer.Parse(SshSig.Dearmor(armored));

        Assert.Equal(armored, container.ToArmored());
    }

    [Fact]
    public void Rsa_vectors_cover_both_sha2_algorithms_and_never_sha1()
    {
        // ssh-keygen picks the RSA signature hash to match the SSHSIG hash algorithm.
        var pairs = VectorSet.Manifest.Signatures
            .Where(s => s.Key.StartsWith("rsa", StringComparison.Ordinal))
            .Select(s => (s.HashAlgorithm, Load(s.Signature).Container.Signature.Algorithm))
            .Distinct()
            .Order();

        Assert.Equal([(SshSig.HashSha256, SshKeyTypes.RsaSha256), (SshSig.HashSha512, SshKeyTypes.RsaSha512)], pairs);
    }

    [Fact]
    public void Dearmor_tolerates_crlf_and_surrounding_whitespace()
    {
        var armored = VectorSet.ReadText(VectorSet.Manifest.Signatures[0].Signature);

        var crlf = "\r\n  " + armored.Replace("\n", "\r\n", StringComparison.Ordinal) + "\r\n";

        Assert.Equal(SshSig.Dearmor(armored), SshSig.Dearmor(crlf));
    }
}
