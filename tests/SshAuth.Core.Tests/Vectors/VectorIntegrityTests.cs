namespace SshAuth.Core.Tests.Vectors;

/// <summary>Guards the vectors themselves, so phase 1 failures point at the code and not at the data.</summary>
[Trait("Roadmap", "1.7")]
public class VectorIntegrityTests
{
    [Fact]
    public void Manifest_covers_every_key_type_namespace_and_hash()
    {
        var m = VectorSet.Manifest;

        Assert.Equal(["ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ed25519", "rsa-2048", "rsa-3072"], m.Keys.Select(k => k.Name).Order());
        Assert.Equal(["sshpoc-enroll-v1", "sshpoc-host-v1", "sshpoc-request-v1"], m.Signatures.Select(s => s.Namespace).Distinct().Order());
        Assert.Equal(["sha256", "sha512"], m.Signatures.Select(s => s.HashAlgorithm).Distinct().Order());
        Assert.All(m.Keys, k => Assert.StartsWith("SHA256:", k.Fingerprint, StringComparison.Ordinal));
    }

    [Theory]
    [MemberData(nameof(VectorSet.SignaturePaths), MemberType = typeof(VectorSet))]
    public void Every_signature_file_is_an_armored_sshsig(string path)
    {
        var vector = VectorSet.Signature(path);
        var armored = VectorSet.ReadText(vector.Signature);

        Assert.StartsWith("-----BEGIN SSH SIGNATURE-----", armored, StringComparison.Ordinal);
        Assert.Contains("-----END SSH SIGNATURE-----", armored, StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(VectorSet.Root, vector.Message)), vector.Message);
    }

    [Fact]
    [Trait("Roadmap", "0.9")]
    public void Messages_are_byte_exact_after_checkout()
    {
        // If git rewrote line endings (e.g. a Windows checkout without the .gitattributes rule),
        // every signature over these messages would silently stop verifying.
        Assert.Equal("line1\r\nline2\nno-trailing-newline"u8.ToArray(), VectorSet.Read("messages/crlf-mixed"));
        Assert.Equal("nul\0inside\0bytes"u8.ToArray(), VectorSet.Read("messages/binary"));
        Assert.Empty(VectorSet.Read("messages/empty"));
        Assert.Equal(65536, VectorSet.Read("messages/random-64k").Length);
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Key_files_are_openssh_format(string name)
    {
        var key = VectorSet.Key(name);

        Assert.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", VectorSet.ReadText(key.Private), StringComparison.Ordinal);
        Assert.EndsWith($"test-{name}@sshpoc", VectorSet.ReadText(key.Public).TrimEnd(), StringComparison.Ordinal);
    }
}
