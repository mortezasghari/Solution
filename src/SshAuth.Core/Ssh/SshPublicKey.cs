using System.Security.Cryptography;

namespace SshAuth.Core.Ssh;

/// <summary>Key type names on the wire (RFC 4253, RFC 5656, RFC 8709, RFC 8332).</summary>
public static class SshKeyTypes
{
    public const string Ed25519 = "ssh-ed25519";
    public const string EcdsaP256 = "ecdsa-sha2-nistp256";
    public const string EcdsaP384 = "ecdsa-sha2-nistp384";
    public const string EcdsaP521 = "ecdsa-sha2-nistp521";
    public const string Rsa = "ssh-rsa";

    /// <summary>RSA signature algorithms we accept. Plain <c>ssh-rsa</c> (SHA-1) is deliberately absent.</summary>
    public const string RsaSha256 = "rsa-sha2-256";
    public const string RsaSha512 = "rsa-sha2-512";
}

/// <summary>
/// An SSH public key, kept as its exact wire blob (protocol.md §1.1). Equality is byte-for-byte on
/// that blob, which is what every trust decision compares (protocol.md §1.3 rule 3).
/// </summary>
public abstract class SshPublicKey : IEquatable<SshPublicKey>
{
    private readonly byte[] _blob;

    private protected SshPublicKey(byte[] blob)
    {
        _blob = blob;
        Fingerprint = "SHA256:" + Base64.EncodeNoPadding(SHA256.HashData(blob));
    }

    /// <summary>Key type as it appears in the blob and in text form, e.g. <c>ssh-ed25519</c>.</summary>
    public abstract string KeyType { get; }

    /// <summary>Size in bits: 256 for Ed25519 and P-256, the modulus size for RSA.</summary>
    public abstract int KeySizeBits { get; }

    public ReadOnlySpan<byte> Blob => _blob;

    /// <summary><c>SHA256:</c> + unpadded base64 of SHA-256(blob), identical to <c>ssh-keygen -l</c>.</summary>
    public string Fingerprint { get; }

    /// <summary>Whether <paramref name="algorithm"/> is an acceptable signature algorithm for this key.</summary>
    public abstract bool IsSignatureAlgorithmAllowed(string algorithm);

    /// <summary>
    /// Verifies <paramref name="signature"/> over <paramref name="data"/>. Returns false, never throws,
    /// for a bad signature, a disallowed algorithm or malformed signature bytes.
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> data, SshSignature signature)
    {
        ArgumentNullException.ThrowIfNull(signature);
        if (!IsSignatureAlgorithmAllowed(signature.Algorithm))
        {
            return false;
        }

        try
        {
            return VerifyCore(data, signature);
        }
        catch (Exception ex) when (ex is SshFormatException or CryptographicException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    private protected abstract bool VerifyCore(ReadOnlySpan<byte> data, SshSignature signature);

    /// <summary>Text form <c>type base64 [comment]</c>, as in authorized_keys or a .pub file.</summary>
    public string ToText(string? comment = null)
    {
        var text = KeyType + " " + Convert.ToBase64String(_blob);
        return string.IsNullOrEmpty(comment) ? text : text + " " + comment;
    }

    public override string ToString() => $"{KeyType} {Fingerprint}";

    /// <summary>Parses a wire blob. Rejects unknown types, trailing bytes and invalid key material.</summary>
    public static SshPublicKey ParseBlob(ReadOnlySpan<byte> blob)
    {
        var reader = new SshReader(blob);
        var type = reader.ReadUtf8();
        var copy = blob.ToArray();

        SshPublicKey key = type switch
        {
            SshKeyTypes.Ed25519 => Ed25519PublicKey.Read(ref reader, copy),
            SshKeyTypes.EcdsaP256 or SshKeyTypes.EcdsaP384 or SshKeyTypes.EcdsaP521 => EcdsaPublicKey.Read(type, ref reader, copy),
            SshKeyTypes.Rsa => RsaPublicKey.Read(ref reader, copy),
            _ => throw new SshFormatException($"unsupported key type '{type}'"),
        };

        reader.EnsureAtEnd();
        return key;
    }

    /// <summary>
    /// Parses the text form <c>type base64 [comment]</c>. Option prefixes (authorized_keys
    /// <c>from=…</c> and similar) are rejected, and the type token must match the type inside the blob.
    /// </summary>
    public static SshPublicKey ParseText(string text, out string? comment)
    {
        ArgumentNullException.ThrowIfNull(text);
        var parts = text.Trim().Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            throw new SshFormatException("expected '<type> <base64> [comment]'");
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(parts[1]);
        }
        catch (FormatException ex)
        {
            // Also what an option prefix looks like: "from=... ssh-ed25519 AAAA...".
            throw new SshFormatException("invalid base64 key data (options before the key type aren't supported)", ex);
        }

        var key = ParseBlob(blob);
        if (!string.Equals(parts[0], key.KeyType, StringComparison.Ordinal))
        {
            throw new SshFormatException($"type '{parts[0]}' doesn't match the key's type '{key.KeyType}'");
        }

        comment = parts.Length == 3 ? parts[2].Trim() : null;
        return key;
    }

    public static SshPublicKey ParseText(string text) => ParseText(text, out _);

    public static bool TryParseText(string text, out SshPublicKey? key, out string? comment)
    {
        try
        {
            key = ParseText(text, out comment);
            return true;
        }
        catch (SshFormatException)
        {
            key = null;
            comment = null;
            return false;
        }
    }

    public bool Equals(SshPublicKey? other) => other is not null && _blob.AsSpan().SequenceEqual(other._blob);

    public override bool Equals(object? obj) => obj is SshPublicKey other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_blob);
        return hash.ToHashCode();
    }

    public static bool operator ==(SshPublicKey? left, SshPublicKey? right) => left?.Equals(right) ?? right is null;

    public static bool operator !=(SshPublicKey? left, SshPublicKey? right) => !(left == right);
}
