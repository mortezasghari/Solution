using SshAuth.Agent;
using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Support;
using SshAuth.Core.Tests.Vectors;
using SshAuth.KeyFile;

namespace SshAuth.Core.Tests.KeyFile;

/// <summary>Roadmap 3.2: the host key file the server writes is a real OpenSSH key.</summary>
[Trait("Roadmap", "3.2")]
public sealed class OpenSshKeyWriterTests : IDisposable
{
    private readonly ShortTempDir _dir = new();

    public void Dispose() => _dir.Dispose();

    private string Write(string content)
    {
        var path = _dir.File("id_ed25519");
        OpenSshKeyWriter.WriteNewPrivateFile(path, content);
        return path;
    }

    [Fact]
    public async Task Written_key_loads_and_signs_with_our_loader()
    {
        var (file, publicKey) = OpenSshKeyWriter.GenerateEd25519("host");
        using var signer = FileKeySigner.Load(Write(file));

        Assert.Equal(publicKey, signer.PublicKey);
        Assert.Equal("host", signer.Comment);
        var container = await signer.SignSshSigAsync("ns", "m"u8.ToArray(), cancellationToken: TestTimeout.Token);
        Assert.True(SshSig.Verify(container, "m"u8, "ns", publicKey).IsValid);
    }

    [Fact]
    public async Task Ssh_keygen_reads_the_written_key()
    {
        var keygen = SshTools.Find("ssh-keygen");
        Assert.SkipWhen(keygen is null, "ssh-keygen not found");
        var (file, publicKey) = OpenSshKeyWriter.GenerateEd25519("host");

        var (exit, output) = await SshTools.RunAsync(keygen!, ["-y", "-f", Write(file)]);

        Assert.True(exit == 0, output);
        Assert.Equal(publicKey, SshPublicKey.ParseText(output.Trim()));
    }

    [Fact]
    public void Same_seed_as_a_vector_gives_the_vectors_public_key()
    {
        // Re-encode the committed ssh-keygen vector's seed and compare: same key, same public half.
        var vector = OpenSshKeyFile.Parse(VectorSet.ReadText(VectorSet.Key("ed25519").Private));
        var expected = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key("ed25519").Public));
        var seed = vector.Fields[1][..32]; // the private field is seed || public

        var (file, publicKey) = OpenSshKeyWriter.Ed25519(seed, "re-encoded");

        Assert.Equal(expected, publicKey);
        using var signer = FileKeySigner.Parse(file);
        Assert.Equal(expected, signer.PublicKey);
    }

    [Fact]
    public void Armor_matches_ssh_keygen_layout()
    {
        var (file, _) = OpenSshKeyWriter.GenerateEd25519("c");
        var lines = file.Split('\n');

        Assert.Equal("-----BEGIN OPENSSH PRIVATE KEY-----", lines[0]);
        Assert.Equal("-----END OPENSSH PRIVATE KEY-----", lines[^2]);
        Assert.Equal(string.Empty, lines[^1]); // trailing LF
        Assert.All(lines[1..^2], l => Assert.InRange(l.Length, 1, 70));
    }

    [Fact]
    public void Each_generated_key_is_new()
    {
        Assert.NotEqual(OpenSshKeyWriter.GenerateEd25519("a").PublicKey, OpenSshKeyWriter.GenerateEd25519("a").PublicKey);
    }

    [Fact]
    public void New_private_file_is_owner_only_and_never_overwrites()
    {
        var path = Write(OpenSshKeyWriter.GenerateEd25519("c").PrivateKeyFile);

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }

        Assert.Throws<IOException>(() => OpenSshKeyWriter.WriteNewPrivateFile(path, "x"));
    }

    [Fact]
    public void Seed_must_be_32_bytes()
    {
        Assert.Throws<ArgumentException>(() => OpenSshKeyWriter.Ed25519(new byte[31], "c"));
    }
}
