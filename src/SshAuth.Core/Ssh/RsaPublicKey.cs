using System.Security.Cryptography;

namespace SshAuth.Core.Ssh;

/// <summary>
/// <c>ssh-rsa</c> key (RFC 4253): <c>string type, mpint e, mpint n</c>. Signatures must be
/// <c>rsa-sha2-256</c> or <c>rsa-sha2-512</c> (RFC 8332); SHA-1 <c>ssh-rsa</c> signatures are rejected.
/// </summary>
public sealed class RsaPublicKey : SshPublicKey
{
    /// <summary>Same floor as OpenSSH's SSH_RSA_MINIMUM_MODULUS_SIZE. Enrolment requires 2048 (protocol.md §8).</summary>
    public const int MinimumKeySizeBits = 1024;

    public const int MaximumKeySizeBits = 16384;

    private readonly RSAParameters _parameters;

    private RsaPublicKey(RSAParameters parameters, int bits, byte[] blob)
        : base(blob)
    {
        _parameters = parameters;
        KeySizeBits = bits;
    }

    public override string KeyType => SshKeyTypes.Rsa;

    public override int KeySizeBits { get; }

    public static RsaPublicKey FromParameters(RSAParameters parameters)
    {
        var blob = new SshWriter().WriteUtf8(SshKeyTypes.Rsa).WriteMpint(parameters.Exponent).WriteMpint(parameters.Modulus).ToArray();
        return (RsaPublicKey)ParseBlob(blob);
    }

    internal static RsaPublicKey Read(ref SshReader reader, byte[] blob)
    {
        var e = reader.ReadMpint();
        var n = reader.ReadMpint();
        if (e.IsEmpty || (e[^1] & 1) == 0)
        {
            throw new SshFormatException("rsa public exponent must be odd and positive");
        }

        if (n.IsEmpty)
        {
            throw new SshFormatException("rsa modulus is zero");
        }

        var bits = (n.Length * 8) - byte.LeadingZeroCount(n[0]);
        if (bits < MinimumKeySizeBits || bits > MaximumKeySizeBits)
        {
            throw new SshFormatException($"rsa key size {bits} bits is outside {MinimumKeySizeBits}..{MaximumKeySizeBits}");
        }

        var parameters = new RSAParameters { Exponent = e.ToArray(), Modulus = n.ToArray() };
        return new RsaPublicKey(parameters, bits, blob);
    }

    public override bool IsSignatureAlgorithmAllowed(string algorithm) => algorithm is SshKeyTypes.RsaSha256 or SshKeyTypes.RsaSha512;

    private protected override bool VerifyCore(ReadOnlySpan<byte> data, SshSignature signature)
    {
        var hash = signature.Algorithm == SshKeyTypes.RsaSha512 ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
        var modulusBytes = _parameters.Modulus!.Length;
        var sig = signature.Signature.Span;
        if (sig.Length > modulusBytes)
        {
            return false;
        }

        // OpenSSH accepts signatures shorter than the modulus and left-pads them; .NET wants the exact length.
        var padded = sig.Length == modulusBytes ? sig.ToArray() : new byte[modulusBytes];
        if (sig.Length < modulusBytes)
        {
            sig.CopyTo(padded.AsSpan(modulusBytes - sig.Length));
        }

        using var rsa = RSA.Create(_parameters);
        return rsa.VerifyData(data, padded, hash, RSASignaturePadding.Pkcs1);
    }
}
