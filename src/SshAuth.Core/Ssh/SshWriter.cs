using System.Buffers;
using System.Buffers.Binary;
using System.Text;

namespace SshAuth.Core.Ssh;

/// <summary>Writer for the SSH wire encoding (RFC 4251 §5). Always produces canonical output.</summary>
public sealed class SshWriter
{
    private readonly ArrayBufferWriter<byte> _buffer;

    public SshWriter(int initialCapacity = 256)
    {
        _buffer = new ArrayBufferWriter<byte>(initialCapacity);
    }

    public int Length => _buffer.WrittenCount;

    public ReadOnlySpan<byte> WrittenSpan => _buffer.WrittenSpan;

    public byte[] ToArray() => _buffer.WrittenSpan.ToArray();

    public SshWriter WriteByte(byte value)
    {
        _buffer.GetSpan(1)[0] = value;
        _buffer.Advance(1);
        return this;
    }

    public SshWriter WriteUInt32(uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(_buffer.GetSpan(4), value);
        _buffer.Advance(4);
        return this;
    }

    /// <summary>Raw bytes with no length prefix (e.g. the <c>SSHSIG</c> magic).</summary>
    public SshWriter WriteRaw(ReadOnlySpan<byte> bytes)
    {
        _buffer.Write(bytes);
        return this;
    }

    /// <summary>SSH <c>string</c>: uint32 length followed by the bytes.</summary>
    public SshWriter WriteString(ReadOnlySpan<byte> bytes)
    {
        WriteUInt32((uint)bytes.Length);
        return WriteRaw(bytes);
    }

    public SshWriter WriteUtf8(string value)
    {
        var count = Encoding.UTF8.GetByteCount(value);
        WriteUInt32((uint)count);
        Encoding.UTF8.GetBytes(value, _buffer.GetSpan(count));
        _buffer.Advance(count);
        return this;
    }

    /// <summary>
    /// SSH <c>mpint</c> from an unsigned big-endian magnitude. Leading zero bytes are stripped and a
    /// 0x00 sign byte is added when the high bit is set, so the output is always minimal.
    /// </summary>
    public SshWriter WriteMpint(ReadOnlySpan<byte> unsignedBigEndian)
    {
        var magnitude = unsignedBigEndian.TrimStart((byte)0);
        if (magnitude.IsEmpty)
        {
            return WriteUInt32(0);
        }

        var needsSignByte = (magnitude[0] & 0x80) != 0;
        WriteUInt32((uint)(magnitude.Length + (needsSignByte ? 1 : 0)));
        if (needsSignByte)
        {
            WriteByte(0);
        }

        return WriteRaw(magnitude);
    }
}
