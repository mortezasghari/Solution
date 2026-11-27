using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Ssh;

[Trait("Roadmap", "1.2")]
public class SshPublicKeyTests
{
    [Theory]
    [Trait("Roadmap", "1.3")]
    [Trait("Roadmap", "1.4")]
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
    [Trait("Roadmap", "1.3")]
    public void Fingerprint_is_sha256_of_the_blob_in_unpadded_base64()
    {
        var key = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key("ed25519").Public));

        var expected = "SHA256:" + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(key.Blob)).TrimEnd('=');

        Assert.Equal(expected, key.Fingerprint);
        Assert.DoesNotContain('=', key.Fingerprint);
        Assert.Equal(50, key.Fingerprint.Length); // "SHA256:" + 43 base64 chars
    }

    [Fact]
    [Trait("Roadmap", "1.4")]
    public void Try_parse_succeeds_for_valid_text()
    {
        var text = VectorSet.ReadText(VectorSet.Key("ecdsa-p384").Public);

        Assert.True(SshPublicKey.TryParseText(text, out var key, out var comment));
        Assert.Equal(VectorSet.Key("ecdsa-p384").Fingerprint, key!.Fingerprint);
        Assert.Equal("test-ecdsa-p384@sshpoc", comment);
    }

    [Fact]
    [Trait("Roadmap", "1.4")]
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
    [Trait("Roadmap", "1.4")]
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

    [Theory]
    [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // identity (order 1)
    [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // order 2
    [InlineData("0000000000000000000000000000000000000000000000000000000000000080")] // order 4
    [InlineData("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")] // order 8
    public void Rejects_ed25519_small_order_points(string hex)
    {
        // Small-order keys would accept signatures that don't depend on the message's signer.
        Assert.Throws<SshFormatException>(() => Ed25519PublicKey.FromRaw(Convert.FromHexString(hex)));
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
