using System.Buffers.Binary;

namespace SshAuth.Agent;

/// <summary>Message framing and numbers from draft-miller-ssh-agent (the subset in protocol.md §2).</summary>
public static class AgentProtocol
{
    public const byte Failure = 5;
    public const byte RequestIdentities = 11;
    public const byte IdentitiesAnswer = 12;
    public const byte SignRequest = 13;
    public const byte SignResponse = 14;

    /// <summary>Legacy failure codes OpenSSH also treats as failure (SSH2_AGENT_FAILURE, SSH_COM_AGENT2_FAILURE).</summary>
    public const byte LegacyFailure = 30;
    public const byte ComFailure = 102;

    public const uint FlagRsaSha256 = 2;
    public const uint FlagRsaSha512 = 4;

    /// <summary>Same limit as OpenSSH (AGENT_MAX_LEN): larger frames are rejected without reading them.</summary>
    public const int MaxMessageLength = 256 * 1024;

    /// <summary>Upper bound on identities in one answer, to cap allocation from a hostile agent.</summary>
    public const int MaxIdentities = 2048;

    public static bool IsFailure(byte type) => type is Failure or LegacyFailure or ComFailure;

    /// <summary>Writes <c>uint32 length || byte type || payload</c>.</summary>
    public static async ValueTask WriteMessageAsync(Stream stream, byte type, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        var frame = new byte[4 + 1 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)(1 + payload.Length));
        frame[4] = type;
        payload.Span.CopyTo(frame.AsSpan(5));
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads one frame and returns its type and payload. Rejects empty, oversized and truncated frames.</summary>
    public static async ValueTask<(byte Type, byte[] Payload)> ReadMessageAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[4];
        await ReadExactlyAsync(stream, header, "message length", cancellationToken).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length == 0)
        {
            throw new AgentProtocolException("agent sent an empty message");
        }

        if (length > MaxMessageLength)
        {
            throw new AgentProtocolException($"agent message of {length} bytes exceeds the {MaxMessageLength}-byte limit");
        }

        var body = new byte[length];
        await ReadExactlyAsync(stream, body, "message body", cancellationToken).ConfigureAwait(false);
        return (body[0], body[1..]);
    }

    private static async ValueTask ReadExactlyAsync(Stream stream, byte[] buffer, string what, CancellationToken cancellationToken)
    {
        try
        {
            await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw new AgentProtocolException($"agent closed the connection while sending the {what}", ex);
        }
    }
}
