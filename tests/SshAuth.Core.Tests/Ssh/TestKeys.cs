using System.Security.Cryptography;
using SshAuth.Core.Ssh;
using BcEd25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

namespace SshAuth.Core.Tests.Ssh;

/// <summary>
/// A freshly generated key that can sign, used to test our own encoders independently of the
/// ssh-keygen vectors (and, in interop tests, to feed ssh-keygen output we produced).
/// </summary>
public sealed class TestKey : IDisposable
{
    private readonly Func<byte[], string, SshSignature> _sign;
    private readonly IDisposable? _owned;

    private TestKey(string name, SshPublicKey publicKey, string defaultAlgorithm, Func<byte[], string, SshSignature> sign, IDisposable? owned = null)
    {
        Name = name;
        PublicKey = publicKey;
        DefaultAlgorithm = defaultAlgorithm;
        _sign = sign;
        _owned = owned;
    }

    public string Name { get; }

    public SshPublicKey PublicKey { get; }

    public string DefaultAlgorithm { get; }

    public SshSignature Sign(byte[] data, string? algorithm = null) => _sign(data, algorithm ?? DefaultAlgorithm);

    /// <summary>Signs <paramref name="message"/> as SSHSIG, the way a real signer will in phase 2.</summary>
    public SshSigContainer SignSshSig(ReadOnlySpan<byte> message, string ns, string hash = SshSig.HashSha512, string? algorithm = null)
    {
        var signature = Sign(SshSig.BuildSignedData(ns, hash, message), algorithm);
        return new SshSigContainer(PublicKey.Blob, ns, hash, signature);
    }

    public void Dispose() => _owned?.Dispose();

    public static IEnumerable<string> Names => ["ed25519", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa-2048"];

    public static TheoryData<string> NameData() => [.. Names];

    public static TestKey Create(string name) => name switch
    {
        "ed25519" => CreateEd25519(),
        "ecdsa-p256" => CreateEcdsa(name, ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256),
        "ecdsa-p384" => CreateEcdsa(name, ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384),
        "ecdsa-p521" => CreateEcdsa(name, ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512),
        "rsa-2048" => CreateRsa(),
        _ => throw new ArgumentOutOfRangeException(nameof(name), name, null),
    };

    private static TestKey CreateEd25519()
    {
        var sk = RandomNumberGenerator.GetBytes(BcEd25519.SecretKeySize);
        var pk = new byte[BcEd25519.PublicKeySize];
        BcEd25519.GeneratePublicKey(sk, 0, pk, 0);

        return new TestKey("ed25519", Ed25519PublicKey.FromRaw(pk), SshKeyTypes.Ed25519, (data, algorithm) =>
        {
            var sig = new byte[BcEd25519.SignatureSize];
            BcEd25519.Sign(sk, 0, data, 0, data.Length, sig, 0);
            return new SshSignature(algorithm, sig);
        });
    }

    private static TestKey CreateEcdsa(string name, ECCurve curve, HashAlgorithmName hash)
    {
        var ecdsa = ECDsa.Create(curve);
        var publicKey = EcdsaPublicKey.FromParameters(ecdsa.ExportParameters(includePrivateParameters: false));

        return new TestKey(name, publicKey, publicKey.KeyType, (data, algorithm) =>
        {
            var p1363 = ecdsa.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return new SshSignature(algorithm, EcdsaPublicKey.P1363ToSsh(p1363));
        }, ecdsa);
    }

    private static TestKey CreateRsa()
    {
        var rsa = RSA.Create(2048);
        var publicKey = RsaPublicKey.FromParameters(rsa.ExportParameters(includePrivateParameters: false));

        return new TestKey("rsa-2048", publicKey, SshKeyTypes.RsaSha512, (data, algorithm) =>
        {
            var hash = algorithm switch
            {
                SshKeyTypes.RsaSha512 => HashAlgorithmName.SHA512,
                SshKeyTypes.RsaSha256 => HashAlgorithmName.SHA256,
                _ => HashAlgorithmName.SHA1, // "ssh-rsa": lets tests build the forbidden SHA-1 case
            };
            return new SshSignature(algorithm, rsa.SignData(data, hash, RSASignaturePadding.Pkcs1));
        }, rsa);
    }
}
