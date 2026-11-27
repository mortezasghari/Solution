using System.Security.Cryptography;
using System.Text;

namespace SshAuth.Core.Ssh;

/// <summary>Why an SSHSIG failed verification. Logged server-side only; clients just get 401.</summary>
public enum SshSigError
{
    None,
    Malformed,
    UnsupportedVersion,
    NamespaceMismatch,
    UnsupportedHashAlgorithm,
    KeyMismatch,
    AlgorithmNotAllowed,
    BadSignature,
}

public readonly record struct SshSigVerification(SshSigError Error, string? Detail = null)
{
    public bool IsValid => Error == SshSigError.None;

    public static SshSigVerification Valid { get; } = new(SshSigError.None);

    public override string ToString() => Detail is null ? Error.ToString() : $"{Error}: {Detail}";
}

/// <summary>
/// The SSHSIG container (OpenSSH PROTOCOL.sshsig, protocol.md §1.3):
/// <c>"SSHSIG" | uint32 version | string publickey | string namespace | string reserved |
/// string hash_algorithm | string signature</c>.
/// </summary>
public sealed class SshSigContainer
{
    public const uint SupportedVersion = 1;

    private readonly byte[] _publicKeyBlob;
    private readonly byte[] _reserved;

    public SshSigContainer(ReadOnlySpan<byte> publicKeyBlob, string @namespace, string hashAlgorithm, SshSignature signature, uint version = SupportedVersion, ReadOnlySpan<byte> reserved = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        _publicKeyBlob = publicKeyBlob.ToArray();
        _reserved = reserved.ToArray();
        Namespace = @namespace;
        HashAlgorithm = hashAlgorithm;
        Signature = signature;
        Version = version;
    }

    public uint Version { get; }

    /// <summary>The signer's key as embedded. Never trusted on its own: compare it with a trusted key.</summary>
    public ReadOnlySpan<byte> PublicKeyBlob => _publicKeyBlob;

    public string Namespace { get; }

    /// <summary>Reserved for future use. Ignored, and not part of the signed data (as in OpenSSH).</summary>
    public ReadOnlySpan<byte> Reserved => _reserved;

    public string HashAlgorithm { get; }

    public SshSignature Signature { get; }

    /// <summary>Parses the embedded public key, e.g. to look up its fingerprint.</summary>
    public SshPublicKey ParsePublicKey() => SshPublicKey.ParseBlob(_publicKeyBlob);

    public static SshSigContainer Parse(ReadOnlySpan<byte> blob)
    {
        var reader = new SshReader(blob);
        if (!reader.ReadRaw(SshSig.Magic.Length).SequenceEqual(SshSig.Magic))
        {
            throw new SshFormatException("missing SSHSIG magic");
        }

        var version = reader.ReadUInt32();
        var publicKey = reader.ReadString();
        var ns = reader.ReadUtf8();
        var reserved = reader.ReadString();
        var hash = reader.ReadUtf8();
        var signature = SshSignature.Parse(reader.ReadString());
        reader.EnsureAtEnd();
        return new SshSigContainer(publicKey, ns, hash, signature, version, reserved);
    }

    public byte[] ToBlob() => new SshWriter()
        .WriteRaw(SshSig.Magic)
        .WriteUInt32(Version)
        .WriteString(_publicKeyBlob)
        .WriteUtf8(Namespace)
        .WriteString(_reserved)
        .WriteUtf8(HashAlgorithm)
        .WriteString(Signature.ToBlob())
        .ToArray();

    /// <summary>ASCII-armored form, byte-identical to what <c>ssh-keygen -Y sign</c> writes.</summary>
    public string ToArmored() => SshSig.Armor(ToBlob());
}

/// <summary>SSHSIG signing and verification helpers (protocol.md §1.3).</summary>
public static class SshSig
{
    public const string HashSha256 = "sha256";
    public const string HashSha512 = "sha512";

    private const string ArmorBegin = "-----BEGIN SSH SIGNATURE-----";
    private const string ArmorEnd = "-----END SSH SIGNATURE-----";
    private const int ArmorLineLength = 70;

    internal static ReadOnlySpan<byte> Magic => "SSHSIG"u8;

    /// <summary>
    /// The bytes actually signed: <c>"SSHSIG" | string namespace | string reserved (empty) |
    /// string hash_algorithm | string H(message)</c>. A signer (agent, key file) signs exactly this.
    /// </summary>
    public static byte[] BuildSignedData(string @namespace, string hashAlgorithm, ReadOnlySpan<byte> message)
    {
        ArgumentException.ThrowIfNullOrEmpty(@namespace);
        var digest = hashAlgorithm switch
        {
            HashSha256 => SHA256.HashData(message),
            HashSha512 => SHA512.HashData(message),
            _ => throw new ArgumentException($"unsupported hash algorithm '{hashAlgorithm}'", nameof(hashAlgorithm)),
        };

        return new SshWriter()
            .WriteRaw(Magic)
            .WriteUtf8(@namespace)
            .WriteString([])
            .WriteUtf8(hashAlgorithm)
            .WriteString(digest)
            .ToArray();
    }

    /// <summary>
    /// Verifies an SSHSIG container against a key the caller already trusts, applying the rules of
    /// protocol.md §1.3 in order. The embedded key must equal <paramref name="trustedKey"/> byte for byte.
    /// </summary>
    public static SshSigVerification Verify(ReadOnlySpan<byte> containerBlob, ReadOnlySpan<byte> message, string expectedNamespace, SshPublicKey trustedKey)
    {
        SshSigContainer container;
        try
        {
            container = SshSigContainer.Parse(containerBlob);
        }
        catch (SshFormatException ex)
        {
            return new(SshSigError.Malformed, ex.Message);
        }

        return Verify(container, message, expectedNamespace, trustedKey);
    }

    public static SshSigVerification Verify(SshSigContainer container, ReadOnlySpan<byte> message, string expectedNamespace, SshPublicKey trustedKey)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentException.ThrowIfNullOrEmpty(expectedNamespace);
        ArgumentNullException.ThrowIfNull(trustedKey);

        // Rule 1: version and namespace. (The magic was checked by Parse.)
        if (container.Version != SshSigContainer.SupportedVersion)
        {
            return new(SshSigError.UnsupportedVersion, $"version {container.Version}");
        }

        if (!string.Equals(container.Namespace, expectedNamespace, StringComparison.Ordinal))
        {
            return new(SshSigError.NamespaceMismatch, $"expected '{expectedNamespace}', got '{container.Namespace}'");
        }

        // Rule 2: hash algorithm.
        if (container.HashAlgorithm is not (HashSha256 or HashSha512))
        {
            return new(SshSigError.UnsupportedHashAlgorithm, container.HashAlgorithm);
        }

        // Rule 3: the embedded key must be exactly the trusted key.
        if (!container.PublicKeyBlob.SequenceEqual(trustedKey.Blob))
        {
            return new(SshSigError.KeyMismatch);
        }

        // Rule 4: signature algorithm allowed for the key type (no SHA-1 RSA, no cross-type).
        if (!trustedKey.IsSignatureAlgorithmAllowed(container.Signature.Algorithm))
        {
            return new(SshSigError.AlgorithmNotAllowed, $"'{container.Signature.Algorithm}' for {trustedKey.KeyType}");
        }

        // Rule 5: the signature over the reconstructed signed data.
        var signedData = BuildSignedData(expectedNamespace, container.HashAlgorithm, message);
        return trustedKey.Verify(signedData, container.Signature) ? SshSigVerification.Valid : new(SshSigError.BadSignature);
    }

    public static string Armor(ReadOnlySpan<byte> blob)
    {
        var base64 = Convert.ToBase64String(blob);
        var sb = new StringBuilder(ArmorBegin.Length + ArmorEnd.Length + base64.Length + (base64.Length / ArmorLineLength) + 4);
        sb.Append(ArmorBegin).Append('\n');
        for (var i = 0; i < base64.Length; i += ArmorLineLength)
        {
            sb.Append(base64, i, Math.Min(ArmorLineLength, base64.Length - i)).Append('\n');
        }

        return sb.Append(ArmorEnd).Append('\n').ToString();
    }

    /// <summary>Strips the armor (tolerating CRLF and surrounding whitespace) and decodes the blob.</summary>
    public static byte[] Dearmor(string armored)
    {
        ArgumentNullException.ThrowIfNull(armored);
        var text = armored.Trim();
        if (!text.StartsWith(ArmorBegin, StringComparison.Ordinal) || !text.EndsWith(ArmorEnd, StringComparison.Ordinal))
        {
            throw new SshFormatException("missing SSH SIGNATURE armor");
        }

        var body = text[ArmorBegin.Length..^ArmorEnd.Length];
        try
        {
            return Convert.FromBase64String(body);
        }
        catch (FormatException ex)
        {
            throw new SshFormatException("invalid base64 in SSH SIGNATURE armor", ex);
        }
    }
}
