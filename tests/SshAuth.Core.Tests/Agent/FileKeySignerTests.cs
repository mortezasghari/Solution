using SshAuth.Agent;
using SshAuth.Core.Ssh;
using SshAuth.KeyFile;
using SshAuth.Core.Tests.Support;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Agent;

/// <summary>Roadmap 2.4: loading <c>openssh-key-v1</c> files, and refusing every unsafe or corrupt one.</summary>
[Trait("Roadmap", "2.4")]
public sealed class FileKeySignerTests : IDisposable
{
    private readonly ShortTempDir _dir = new();

    public void Dispose() => _dir.Dispose();

    private static string VectorText(string keyName) => VectorSet.ReadText(VectorSet.Key(keyName).Private);

    private static KeyFileException Rejects(string armored) => Assert.Throws<KeyFileException>(() => FileKeySigner.Parse(armored, "test-key"));

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public async Task Loads_every_ssh_keygen_key_and_signs(string keyName)
    {
        using var signer = FileKeySigner.Load(_dir.PrivateKeyCopy(keyName));

        var expected = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key(keyName).Public));
        Assert.Equal(expected, signer.PublicKey);
        Assert.Equal(VectorSet.Key(keyName).Fingerprint, signer.PublicKey.Fingerprint);
        Assert.Equal($"test-{keyName}@sshpoc", signer.Comment);

        var signature = await signer.SignAsync("data"u8.ToArray(), TestTimeout.Token);
        Assert.True(expected.Verify("data"u8, signature));
    }

    [Fact]
    public void Group_or_world_readable_key_file_is_refused_on_unix()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix permissions don't apply on Windows");
            return;
        }

        var path = _dir.PrivateKeyCopy("ed25519");
        foreach (var mode in new[] { UnixFileMode.GroupRead, UnixFileMode.OtherRead, UnixFileMode.GroupWrite, UnixFileMode.OtherExecute })
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | mode);
            var ex = Assert.Throws<KeyFileException>(() => FileKeySigner.Load(path));
            Assert.Contains("too open", ex.Message, StringComparison.Ordinal);
        }

        File.SetUnixFileMode(path, UnixFileMode.UserRead);
        using var _ = FileKeySigner.Load(path); // 0400 is fine
    }

    [Fact]
    public void Missing_file_is_a_clear_error()
    {
        var ex = Assert.Throws<KeyFileException>(() => FileKeySigner.Load(_dir.File("nope")));
        Assert.Contains("not found", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("aes256-ctr", "bcrypt")]
    [InlineData("chacha20-poly1305@openssh.com", "bcrypt")]
    [InlineData("bogus-cipher", "none")]
    public void Encrypted_or_unknown_cipher_is_refused_with_agent_hint(string cipher, string kdf)
    {
        var file = OpenSshKeyFile.Parse(VectorText("ed25519"));
        file.Cipher = cipher;
        file.Kdf = kdf;
        file.KdfOptions = kdf == "none" ? [] : new SshWriter().WriteString(new byte[16]).WriteUInt32(16).ToArray();

        var ex = Rejects(file.ToArmored());

        Assert.Contains("passphrase-protected", ex.Message, StringComparison.Ordinal);
        Assert.Contains(cipher, ex.Message, StringComparison.Ordinal);
        Assert.Contains("ssh-agent", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Real_passphrase_protected_key_is_refused()
    {
        var sshKeygen = SshTools.Find("ssh-keygen");
        Assert.SkipWhen(sshKeygen is null, "ssh-keygen not found");

        var path = _dir.File("encrypted");
        var (exit, output) = await SshTools.RunAsync(sshKeygen!, ["-q", "-t", "ed25519", "-N", "secret passphrase", "-f", path]);
        Assert.True(exit == 0, output);

        var ex = Assert.Throws<KeyFileException>(() => FileKeySigner.Parse(File.ReadAllText(path)));
        Assert.Contains("passphrase-protected", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Kdf_on_an_unencrypted_key_is_malformed()
    {
        var file = OpenSshKeyFile.Parse(VectorText("ed25519"));
        file.Kdf = "bcrypt";
        Assert.Contains("malformed", Rejects(file.ToArmored()).Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Check_bytes_mismatch_is_refused(string keyName)
    {
        var file = OpenSshKeyFile.Parse(VectorText(keyName));
        file.Check2 ^= 1;
        Assert.Contains("check bytes", Rejects(file.ToArmored()).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Outer_public_key_that_does_not_match_the_private_part_is_refused()
    {
        var file = OpenSshKeyFile.Parse(VectorText("rsa-2048"));
        file.PublicBlob = OpenSshKeyFile.Parse(VectorText("rsa-3072")).PublicBlob;
        Assert.Contains("doesn't match", Rejects(file.ToArmored()).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ed25519", 1)] // seed||pk: changing the seed changes the derived public key
    [InlineData("ecdsa-p256", 2)] // private scalar d
    [InlineData("ecdsa-p521", 2)]
    [InlineData("rsa-2048", 2)] // private exponent d (Windows CNG ignores d when signing: found on CI)
    [InlineData("rsa-2048", 3)] // iqmp
    [InlineData("rsa-3072", 4)] // p
    [InlineData("rsa-3072", 5)] // q
    public void Private_key_that_does_not_belong_to_the_public_key_is_refused(string keyName, int field)
    {
        var file = OpenSshKeyFile.Parse(VectorText(keyName));
        var value = file.Fields[field];
        value[keyName == "ed25519" ? 0 : ^1] ^= 0x01;

        Rejects(file.ToArmored());
    }

    [Fact]
    public void Ed25519_with_mismatched_embedded_public_key_is_refused()
    {
        var file = OpenSshKeyFile.Parse(VectorText("ed25519"));
        file.Fields[1][^1] ^= 0x01; // last byte of sk = last byte of its embedded public key copy
        Assert.Contains("embedded public key", Rejects(file.ToArmored()).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Bad_padding_is_refused()
    {
        var file = OpenSshKeyFile.Parse(VectorText("ed25519"));
        Assert.NotEmpty(file.Padding!);
        file.Padding![^1] ^= 0xff;
        Assert.Contains("padding", Rejects(file.ToArmored()).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Multiple_keys_in_one_file_are_refused()
    {
        var file = OpenSshKeyFile.Parse(VectorText("ed25519"));
        file.KeyCount = 2;
        Assert.Contains("2 keys", Rejects(file.ToArmored()).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----", "PEM")]
    [InlineData("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----", "PEM")]
    [InlineData("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== comment", "not an OpenSSH private key")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\n!!!\n-----END OPENSSH PRIVATE KEY-----", "base64")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", "malformed")]
    public void Wrong_formats_get_a_clear_error(string text, string expected)
    {
        Assert.Contains(expected, Rejects(text).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Re_encoded_vector_still_loads()
    {
        // Guards the corruption helper itself: an unmodified round trip must stay valid.
        using var signer = FileKeySigner.Parse(OpenSshKeyFile.Parse(VectorText("ecdsa-p384")).ToArmored());
        Assert.Equal(VectorSet.Key("ecdsa-p384").Fingerprint, signer.PublicKey.Fingerprint);
    }

    [Fact]
    public void Tolerates_crlf_line_endings()
    {
        using var signer = FileKeySigner.Parse(VectorText("ed25519").Replace("\n", "\r\n", StringComparison.Ordinal));
        Assert.Equal(VectorSet.Key("ed25519").Fingerprint, signer.PublicKey.Fingerprint);
    }
}
