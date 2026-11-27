using System.Security.Cryptography;

namespace SshAuth.Core.Ssh;

/// <summary>
/// <c>ecdsa-sha2-nistp256/384/521</c> (RFC 5656): <c>string type, string curve, string Q</c>, with Q an
/// uncompressed point. Signatures are <c>mpint r, mpint s</c>, converted to IEEE P1363 for .NET.
/// </summary>
public sealed class EcdsaPublicKey : SshPublicKey
{
    private readonly string _keyType;
    private readonly Curve _curve;
    private readonly ECParameters _parameters;

    private EcdsaPublicKey(string keyType, Curve curve, ECParameters parameters, byte[] blob)
        : base(blob)
    {
        _keyType = keyType;
        _curve = curve;
        _parameters = parameters;
    }

    public override string KeyType => _keyType;

    public override int KeySizeBits => _curve.Bits;

    /// <summary>Curve identifier as written in the blob: <c>nistp256</c>, <c>nistp384</c> or <c>nistp521</c>.</summary>
    public string CurveName => _curve.Name;

    public HashAlgorithmName HashAlgorithm => _curve.Hash;

    /// <summary>Size in bytes of one coordinate, and of each of r and s in P1363 form.</summary>
    public int FieldSizeBytes => _curve.FieldBytes;

    public static EcdsaPublicKey FromParameters(ECParameters parameters)
    {
        var curve = Curve.FromOid(parameters.Curve.Oid)
                    ?? throw new SshFormatException("only NIST P-256, P-384 and P-521 are supported");
        var q = new byte[1 + (2 * curve.FieldBytes)];
        q[0] = 0x04;
        parameters.Q.X!.CopyTo(q.AsSpan(1 + curve.FieldBytes - parameters.Q.X!.Length));
        parameters.Q.Y!.CopyTo(q.AsSpan(1 + (2 * curve.FieldBytes) - parameters.Q.Y!.Length));

        var blob = new SshWriter().WriteUtf8(curve.KeyType).WriteUtf8(curve.Name).WriteString(q).ToArray();
        return (EcdsaPublicKey)ParseBlob(blob);
    }

    internal static EcdsaPublicKey Read(string keyType, ref SshReader reader, byte[] blob)
    {
        var curve = Curve.FromKeyType(keyType)!;
        var curveName = reader.ReadUtf8();
        if (curveName != curve.Name)
        {
            throw new SshFormatException($"curve '{curveName}' doesn't match key type '{keyType}'");
        }

        var q = reader.ReadString();
        if (q.Length != 1 + (2 * curve.FieldBytes) || q[0] != 0x04)
        {
            throw new SshFormatException($"{curve.Name} public point must be uncompressed ({1 + (2 * curve.FieldBytes)} bytes starting 0x04)");
        }

        var parameters = new ECParameters
        {
            Curve = curve.EcCurve,
            Q = new ECPoint
            {
                X = q.Slice(1, curve.FieldBytes).ToArray(),
                Y = q.Slice(1 + curve.FieldBytes, curve.FieldBytes).ToArray(),
            },
        };

        try
        {
            // Import validates that the point is on the curve; reject now rather than at verify time.
            using var probe = ECDsa.Create(parameters);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            // Windows CNG reports an off-curve point as PlatformNotSupportedException ("curve ... not
            // valid for this platform"); OpenSSL and Apple throw CryptographicException.
            throw new SshFormatException($"{curve.Name} public point is not on the curve", ex);
        }

        return new EcdsaPublicKey(keyType, curve, parameters, blob);
    }

    public override bool IsSignatureAlgorithmAllowed(string algorithm) => algorithm == _keyType;

    private protected override bool VerifyCore(ReadOnlySpan<byte> data, SshSignature signature)
    {
        var p1363 = SshToP1363(signature.Signature.Span, _curve.FieldBytes);
        using var ecdsa = ECDsa.Create(_parameters);
        return ecdsa.VerifyData(data, p1363, _curve.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <summary>SSH <c>mpint r, mpint s</c> → fixed-width <c>r || s</c>. Throws on malformed or oversized values.</summary>
    public static byte[] SshToP1363(ReadOnlySpan<byte> sshSignature, int fieldSizeBytes)
    {
        var reader = new SshReader(sshSignature);
        var r = reader.ReadMpint();
        var s = reader.ReadMpint();
        reader.EnsureAtEnd();
        if (r.IsEmpty || s.IsEmpty || r.Length > fieldSizeBytes || s.Length > fieldSizeBytes)
        {
            throw new SshFormatException("ecdsa signature component out of range");
        }

        var result = new byte[2 * fieldSizeBytes];
        r.CopyTo(result.AsSpan(fieldSizeBytes - r.Length));
        s.CopyTo(result.AsSpan((2 * fieldSizeBytes) - s.Length));
        return result;
    }

    /// <summary>Fixed-width <c>r || s</c> (what .NET signs) → SSH <c>mpint r, mpint s</c>.</summary>
    public static byte[] P1363ToSsh(ReadOnlySpan<byte> p1363)
    {
        if (p1363.IsEmpty || p1363.Length % 2 != 0)
        {
            throw new ArgumentException("P1363 signature must be two equal-length halves", nameof(p1363));
        }

        var half = p1363.Length / 2;
        return new SshWriter().WriteMpint(p1363[..half]).WriteMpint(p1363[half..]).ToArray();
    }

    private sealed record Curve(string KeyType, string Name, ECCurve EcCurve, string Oid, int Bits, int FieldBytes, HashAlgorithmName Hash)
    {
        private static readonly Curve[] All =
        [
            new(SshKeyTypes.EcdsaP256, "nistp256", ECCurve.NamedCurves.nistP256, "1.2.840.10045.3.1.7", 256, 32, HashAlgorithmName.SHA256),
            new(SshKeyTypes.EcdsaP384, "nistp384", ECCurve.NamedCurves.nistP384, "1.3.132.0.34", 384, 48, HashAlgorithmName.SHA384),
            new(SshKeyTypes.EcdsaP521, "nistp521", ECCurve.NamedCurves.nistP521, "1.3.132.0.35", 521, 66, HashAlgorithmName.SHA512),
        ];

        public static Curve? FromKeyType(string keyType) => All.FirstOrDefault(c => c.KeyType == keyType);

        public static Curve? FromOid(Oid oid)
        {
            // Platforms differ in what an exported curve carries: the OID value, or only a friendly
            // name, which also varies (nistP256 on OpenSSL, ECDSA_P256 on CNG, secp256r1 elsewhere).
            return All.FirstOrDefault(c =>
                c.Oid == oid.Value
                || c.FriendlyNames.Contains(oid.FriendlyName ?? string.Empty, StringComparer.OrdinalIgnoreCase));
        }

        private string[] FriendlyNames => Bits switch
        {
            256 => ["nistP256", "ECDSA_P256", "secp256r1", "prime256v1"],
            384 => ["nistP384", "ECDSA_P384", "secp384r1"],
            _ => ["nistP521", "ECDSA_P521", "secp521r1"],
        };
    }
}
