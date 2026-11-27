namespace SshAuth.Core.Ssh;

/// <summary>
/// An SSH signature blob (protocol.md §1.2): <c>string algorithm, string signature</c>.
/// <see cref="Signature"/> holds the algorithm-specific bytes: raw Ed25519 or PKCS#1 bytes, or
/// <c>mpint r, mpint s</c> for ECDSA.
/// </summary>
public sealed class SshSignature
{
    public SshSignature(string algorithm, ReadOnlyMemory<byte> signature)
    {
        ArgumentException.ThrowIfNullOrEmpty(algorithm);
        Algorithm = algorithm;
        Signature = signature;
    }

    public string Algorithm { get; }

    public ReadOnlyMemory<byte> Signature { get; }

    public static SshSignature Parse(ReadOnlySpan<byte> blob)
    {
        var reader = new SshReader(blob);
        var algorithm = reader.ReadUtf8();
        var signature = reader.ReadString().ToArray();
        reader.EnsureAtEnd();
        if (algorithm.Length == 0)
        {
            throw new SshFormatException("empty signature algorithm");
        }

        return new SshSignature(algorithm, signature);
    }

    public byte[] ToBlob() => new SshWriter().WriteUtf8(Algorithm).WriteString(Signature.Span).ToArray();
}
