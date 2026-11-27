using SshAuth.Core.Ssh;

namespace SshAuth.Core.Tests.Ssh;

[Trait("Roadmap", "1.1")]
public class SshWireTests
{
    // RFC 4251 §5 mpint examples (non-negative ones).
    [Theory]
    [InlineData("", "00000000")]
    [InlineData("09a378f9b2e332a7", "0000000809a378f9b2e332a7")]
    [InlineData("80", "000000020080")]
    [InlineData("0080", "000000020080")] // leading zeros in the input are stripped
    [InlineData("7f", "000000017f")]
    public void Mpint_encoding_matches_rfc4251(string magnitudeHex, string wireHex)
    {
        var wire = new SshWriter().WriteMpint(Convert.FromHexString(magnitudeHex)).ToArray();
        Assert.Equal(wireHex, Convert.ToHexStringLower(wire));

        var reader = new SshReader(wire);
        Assert.Equal(Convert.FromHexString(magnitudeHex.TrimStart('0').Length % 2 == 1 ? "0" + magnitudeHex.TrimStart('0') : magnitudeHex.TrimStart('0')), reader.ReadMpint().ToArray());
        reader.EnsureAtEnd();
    }

    [Theory]
    [InlineData("00000002edcc", "negative")] // -1234 from RFC 4251
    [InlineData("0000000100", "non-minimal")] // zero must be empty
    [InlineData("00000002007f", "non-minimal")] // unnecessary 0x00
    public void Mpint_rejects_negative_and_non_minimal(string wireHex, string reason)
    {
        var ex = Assert.Throws<SshFormatException>(() => new SshReader(Convert.FromHexString(wireHex)).ReadMpint());
        Assert.Contains(reason, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Round_trips_every_primitive()
    {
        var blob = new SshWriter()
            .WriteByte(0xab)
            .WriteUInt32(0xdeadbeef)
            .WriteString("bytes"u8)
            .WriteUtf8("ssh-ed25519")
            .WriteString([])
            .WriteRaw("SSHSIG"u8)
            .ToArray();

        var reader = new SshReader(blob);
        Assert.Equal(0xab, reader.ReadByte());
        Assert.Equal(0xdeadbeefu, reader.ReadUInt32());
        Assert.Equal("bytes"u8.ToArray(), reader.ReadString().ToArray());
        Assert.Equal("ssh-ed25519", reader.ReadUtf8());
        Assert.True(reader.ReadString().IsEmpty);
        Assert.Equal("SSHSIG"u8.ToArray(), reader.ReadRaw(6).ToArray());
        Assert.True(reader.IsAtEnd);
    }

    [Theory]
    [InlineData("000000")] // truncated length
    [InlineData("0000000561")] // claims 5 bytes, has 1
    [InlineData("ffffffff61")] // huge length must not overflow
    public void Truncated_or_oversized_strings_throw(string wireHex)
    {
        Assert.Throws<SshFormatException>(() => new SshReader(Convert.FromHexString(wireHex)).ReadString());
    }

    [Fact]
    public void Utf8_strings_are_length_prefixed_in_bytes_not_chars()
    {
        var blob = new SshWriter().WriteUtf8("é✓").ToArray();

        Assert.Equal("00000005c3a9e29c93", Convert.ToHexStringLower(blob));
        Assert.Equal("é✓", new SshReader(blob).ReadUtf8());
    }

    [Fact]
    public void Read_raw_rejects_negative_counts()
    {
        Assert.Throws<SshFormatException>(() => new SshReader([1, 2]).ReadRaw(-1));
    }

    [Fact]
    public void Invalid_utf8_throws()
    {
        Assert.Throws<SshFormatException>(() => new SshReader(Convert.FromHexString("00000001ff")).ReadUtf8());
    }

    [Fact]
    public void Trailing_bytes_are_rejected()
    {
        Assert.Throws<SshFormatException>(() =>
        {
            var reader = new SshReader(Convert.FromHexString("0000000000"));
            reader.ReadString();
            reader.EnsureAtEnd();
        });
    }
}
