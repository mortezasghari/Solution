using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Ssh;

public class SshPublicKeyTests
{
    [Theory]
    [MemberData(nameof(VectorSet.KeyNames), MemberType = typeof(VectorSet))]
    public void Parses_ssh_keygen_pub_files_with_matching_fingerprint(string name)
    {
        var vector = VectorSet.Key(name);
        var text = VectorSet.ReadText(vector.Public);

        var key = SshPublicKey.ParseText(text, out var comment);

        Assert.Equal(vector.Fingerprint, key.Fingerprint);
        Assert.Equal($"test-{name}@sshpoc", comment);
        Assert.Equal(text.TrimEnd(), key.ToText(comment));
    }

    [Theory]
    [InlineData("ed25519", typeof(Ed25519PublicKey), SshKeyTypes.Ed25519, 256)]
    [InlineData("ecdsa-p256", typeof(EcdsaPublicKey), SshKeyTypes.EcdsaP256, 256)]
    [InlineData("ecdsa-p384", typeof(EcdsaPublicKey), SshKeyTypes.EcdsaP384, 384)]
    [InlineData("ecdsa-p521", typeof(EcdsaPublicKey), SshKeyTypes.EcdsaP521, 521)]
    [InlineData("rsa-2048", typeof(RsaPublicKey), SshKeyTypes.Rsa, 2048)]
    [InlineData("rsa-3072", typeof(RsaPublicKey), SshKeyTypes.Rsa, 3072)]
    public void Reports_type_and_size(string name, Type expectedClass, string keyType, int bits)
    {
        var key = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key(name).Public));

        Assert.IsType(expectedClass, key);
        Assert.Equal(keyType, key.KeyType);
        Assert.Equal(bits, key.KeySizeBits);
    }

    [Theory]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public void Keys_built_from_dotnet_parameters_round_trip(string name)
    {
        using var testKey = TestKey.Create(name);

        var reparsed = SshPublicKey.ParseText(testKey.PublicKey.ToText("c"));

        Assert.Equal(testKey.PublicKey, reparsed);
        Assert.Equal(testKey.PublicKey.Fingerprint, reparsed.Fingerprint);
    }

    [Fact]
    public void Equality_is_by_blob()
    {
        var text = VectorSet.ReadText(VectorSet.Key("ed25519").Public);
        var a = SshPublicKey.ParseText(text);
        var b = SshPublicKey.ParseText(text.Replace("test-ed25519@sshpoc", "other comment", StringComparison.Ordinal));
        var c = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key("ecdsa-p256").Public));

        Assert.Equal(a, b);
        Assert.True(a == b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
        Assert.NotEqual(a, c);
    }

    [Fact]
    public void Comment_may_contain_spaces_and_is_optional()
    {
        var parts = VectorSet.ReadText(VectorSet.Key("ed25519").Public).Split(' ');

        SshPublicKey.ParseText($"{parts[0]} {parts[1]}  my laptop key ", out var comment);
        Assert.Equal("my laptop key", comment);

        SshPublicKey.ParseText($"{parts[0]} {parts[1]}", out comment);
        Assert.Null(comment);
    }

    public static TheoryData<string, string> InvalidText()
    {
        var ed = VectorSet.ReadText(VectorSet.Key("ed25519").Public).Split(' ');
        var p256 = VectorSet.ReadText(VectorSet.Key("ecdsa-p256").Public).Split(' ');
        return new()
        {
            { "", "expected" },
            { ed[0], "expected" },
            { $"ssh-rsa {ed[1]}", "doesn't match" },
            { $"{ed[0]} not*base64", "base64" },
            { $"from=\"10.0.0.1\" {ed[0]} {ed[1]}", "options" },
            { $"no-pty {ed[0]} {ed[1]}", "options" },
            { $"{p256[0]} {ed[1]}", "doesn't match" },
        };
    }

    [Theory]
    [MemberData(nameof(InvalidText))]
    public void Rejects_invalid_text(string text, string reason)
    {
        var ex = Assert.Throws<SshFormatException>(() => SshPublicKey.ParseText(text));
        Assert.Contains(reason, ex.Message, StringComparison.Ordinal);
        Assert.False(SshPublicKey.TryParseText(text, out _, out _));
    }

    public static TheoryData<string, string> InvalidBlobs()
    {
        static string Blob(Action<SshWriter> build)
        {
            var w = new SshWriter();
            build(w);
            return Convert.ToHexString(w.WriteSpan());
        }

        var validEd = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key("ed25519").Public));
        var p256 = (EcdsaPublicKey)SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key("ecdsa-p256").Public));
        var q = new SshReader(p256.Blob);
        q.ReadString();
        q.ReadString();
        var point = q.ReadString().ToArray();
        var offCurve = (byte[])point.Clone();
        offCurve[^1] ^= 0x01;

        var smallModulus = new byte[64];
        smallModulus[0] = 0xc1;
        smallModulus[^1] = 0x01;

        return new()
        {
            { Blob(w => w.WriteUtf8("ssh-dss").WriteMpint([1])), "unsupported key type" },
            { Blob(w => w.WriteUtf8("ssh-ed25519-cert-v01@openssh.com")), "unsupported key type" },
            { Blob(w => w.WriteUtf8("sk-ssh-ed25519@openssh.com")), "unsupported key type" },
            { Blob(w => w.WriteRaw(validEd.Blob).WriteByte(0)), "trailing" },
            { Blob(w => w.WriteUtf8(SshKeyTypes.Ed25519).WriteString(new byte[31])), "32 bytes" },
            { Blob(w => w.WriteUtf8(SshKeyTypes.EcdsaP256).WriteUtf8("nistp384").WriteString(point)), "doesn't match" },
            { Blob(w => w.WriteUtf8(SshKeyTypes.EcdsaP256).WriteUtf8("nistp256").WriteString(point.AsSpan(0, 33))), "uncompressed" },
            { Blob(w => w.WriteUtf8(SshKeyTypes.EcdsaP256).WriteUtf8("nistp256").WriteString(offCurve)), "not on the curve" },
            { Blob(w => w.WriteUtf8(SshKeyTypes.Rsa).WriteMpint([0x01, 0x00, 0x01]).WriteMpint(smallModulus)), "outside" },
            { Blob(w => w.WriteUtf8(SshKeyTypes.Rsa).WriteMpint([0x02]).WriteMpint(smallModulus)), "odd" },
        };
    }

    [Theory]
    [MemberData(nameof(InvalidBlobs))]
    public void Rejects_invalid_blobs(string blobHex, string reason)
    {
        var ex = Assert.Throws<SshFormatException>(() => SshPublicKey.ParseBlob(Convert.FromHexString(blobHex)));
        Assert.Contains(reason, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_ed25519_point_not_on_curve()
    {
        // y = 2 has no matching x on edwards25519, so full validation must fail.
        var notOnCurve = new byte[32];
        notOnCurve[0] = 2;

        Assert.Throws<SshFormatException>(() => Ed25519PublicKey.FromRaw(notOnCurve));
    }
}

internal static class SshWriterTestExtensions
{
    public static byte[] WriteSpan(this SshWriter writer) => writer.ToArray();
}
