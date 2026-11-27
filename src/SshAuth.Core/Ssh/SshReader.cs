using System.Buffers.Binary;
using System.Text;

namespace SshAuth.Core.Ssh;

/// <summary>
/// Strict reader for the SSH wire encoding (RFC 4251 §5). Every malformed or non-canonical input
/// throws <see cref="SshFormatException"/>; nothing is silently accepted.
/// </summary>
public ref struct SshReader
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly ReadOnlySpan<byte> _data;
    private int _position;

    public SshReader(ReadOnlySpan<byte> data)
    {
        _data = data;
        _position = 0;
    }

    public readonly int Remaining => _data.Length - _position;

    public readonly bool IsAtEnd => _position == _data.Length;

    public byte ReadByte() => ReadRaw(1)[0];

    public uint ReadUInt32() => BinaryPrimitives.ReadUInt32BigEndian(ReadRaw(4));

    public ReadOnlySpan<byte> ReadRaw(int count)
    {
        if (count < 0 || count > Remaining)
        {
            throw new SshFormatException($"truncated data: need {count} bytes, {Remaining} left");
        }

        var slice = _data.Slice(_position, count);
        _position += count;
        return slice;
    }

    /// <summary>SSH <c>string</c>: uint32 length followed by that many bytes.</summary>
    public ReadOnlySpan<byte> ReadString()
    {
        var length = ReadUInt32();
        if (length > (uint)Remaining)
        {
            throw new SshFormatException($"string length {length} exceeds remaining {Remaining} bytes");
        }

        return ReadRaw((int)length);
    }

    /// <summary>SSH <c>string</c> decoded as strict UTF-8 (algorithm names, namespaces).</summary>
    public string ReadUtf8()
    {
        var bytes = ReadString();
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException ex)
        {
            throw new SshFormatException("string is not valid UTF-8", ex);
        }
    }

    /// <summary>
    /// SSH <c>mpint</c>, restricted to non-negative values as every use in this protocol is.
    /// Returns the unsigned big-endian magnitude without the sign byte; zero is an empty span.
    /// Rejects negative values and non-minimal encodings, as RFC 4251 requires.
    /// </summary>
    public ReadOnlySpan<byte> ReadMpint()
    {
        var bytes = ReadString();
        if (bytes.IsEmpty)
        {
            return bytes;
        }

        if ((bytes[0] & 0x80) != 0)
        {
            throw new SshFormatException("negative mpint");
        }

        if (bytes[0] == 0)
        {
            if (bytes.Length == 1 || (bytes[1] & 0x80) == 0)
            {
                throw new SshFormatException("non-minimal mpint encoding");
            }

            return bytes[1..];
        }

        return bytes;
    }

    /// <summary>Asserts that every byte was consumed: trailing data is an error, not padding.</summary>
    public readonly void EnsureAtEnd()
    {
        if (!IsAtEnd)
        {
            throw new SshFormatException($"{Remaining} unexpected trailing bytes");
        }
    }
}
