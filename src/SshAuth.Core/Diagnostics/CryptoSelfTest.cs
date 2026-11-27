using System.Security.Cryptography;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.EC.Rfc8032;
using SshAuth.Core.Ssh;

namespace SshAuth.Core.Diagnostics;

public enum SelfTestStatus
{
    Pass,
    Fail,
    Unsupported,
}

public sealed record SelfTestResult(string Name, SelfTestStatus Status, string? Detail = null);

/// <summary>
/// Exercises every primitive the protocol relies on, with the same libraries the real code uses.
/// Run from unit tests and from the AOT-published client (<c>sshpoc selftest</c>) so each
/// OS/RID proves its crypto backend works under Native AOT.
/// </summary>
public static class CryptoSelfTest
{
    public static IReadOnlyList<SelfTestResult> Run() =>
    [
        Check("ed25519 (BouncyCastle)", Ed25519RoundTrip),
        Check("x25519 (BouncyCastle)", X25519Agreement),
        Check("ecdsa-sha2-nistp256", () => EcdsaRoundTrip(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256)),
        Check("ecdsa-sha2-nistp384", () => EcdsaRoundTrip(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384)),
        Check("ecdsa-sha2-nistp521", () => EcdsaRoundTrip(ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512)),
        Check("rsa-sha2-512", RsaRoundTrip),
        Check("hkdf-sha256", HkdfDeterministic),
        Check("aes-256-gcm", AesGcmRoundTrip),
        ChaChaCheck(),
        Check("sshsig ssh-ed25519", SshSigEd25519),
        Check("sshsig ecdsa-sha2-nistp256", () => SshSigEcdsa(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256)),
        Check("sshsig ecdsa-sha2-nistp521", () => SshSigEcdsa(ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512)),
        Check("sshsig rsa-sha2-512", SshSigRsa),
    ];

    private static SelfTestResult Check(string name, Func<bool> test)
    {
        try
        {
            return new SelfTestResult(name, test() ? SelfTestStatus.Pass : SelfTestStatus.Fail);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or SshFormatException)
        {
            return new SelfTestResult(name, SelfTestStatus.Fail, ex.Message);
        }
    }

    // SSHSIG end to end: build signed data, serialize + armor the container, parse it back, verify,
    // and check that a tampered message fails. Exercises SshAuth.Core.Ssh inside the AOT binary.
    private static bool SshSigRoundTrip(SshPublicKey key, string algorithm, Func<byte[], byte[]> sign)
    {
        const string ns = "sshpoc-selftest-v1";
        var signature = new SshSignature(algorithm, sign(SshSig.BuildSignedData(ns, SshSig.HashSha512, Message)));
        var armored = new SshSigContainer(key.Blob, ns, SshSig.HashSha512, signature).ToArmored();

        var reparsedKey = SshPublicKey.ParseText(key.ToText("selftest"));
        var blob = SshSig.Dearmor(armored);
        return reparsedKey.Equals(key)
               && SshSig.Verify(blob, Message, ns, reparsedKey).IsValid
               && SshSig.Verify(blob, Tampered(), ns, reparsedKey).Error == SshSigError.BadSignature;
    }

    private static bool SshSigEd25519()
    {
        var sk = RandomNumberGenerator.GetBytes(Ed25519.SecretKeySize);
        var pk = new byte[Ed25519.PublicKeySize];
        Ed25519.GeneratePublicKey(sk, 0, pk, 0);
        return SshSigRoundTrip(Ed25519PublicKey.FromRaw(pk), SshKeyTypes.Ed25519, data =>
        {
            var sig = new byte[Ed25519.SignatureSize];
            Ed25519.Sign(sk, 0, data, 0, data.Length, sig, 0);
            return sig;
        });
    }

    private static bool SshSigEcdsa(ECCurve curve, HashAlgorithmName hash)
    {
        using var key = ECDsa.Create(curve);
        var publicKey = EcdsaPublicKey.FromParameters(key.ExportParameters(includePrivateParameters: false));
        return SshSigRoundTrip(publicKey, publicKey.KeyType, data =>
            EcdsaPublicKey.P1363ToSsh(key.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
    }

    private static bool SshSigRsa()
    {
        using var key = RSA.Create(2048);
        var publicKey = RsaPublicKey.FromParameters(key.ExportParameters(includePrivateParameters: false));
        return SshSigRoundTrip(publicKey, SshKeyTypes.RsaSha512, data =>
            key.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1));
    }

    private static readonly byte[] Message = "sshpoc self-test message"u8.ToArray();

    private static byte[] Tampered()
    {
        var copy = (byte[])Message.Clone();
        copy[0] ^= 0x01;
        return copy;
    }

    private static bool Ed25519RoundTrip()
    {
        var sk = RandomNumberGenerator.GetBytes(Ed25519.SecretKeySize);
        var pk = new byte[Ed25519.PublicKeySize];
        Ed25519.GeneratePublicKey(sk, 0, pk, 0);

        var sig = new byte[Ed25519.SignatureSize];
        Ed25519.Sign(sk, 0, Message, 0, Message.Length, sig, 0);

        var tampered = Tampered();
        return Ed25519.Verify(sig, 0, pk, 0, Message, 0, Message.Length)
               && !Ed25519.Verify(sig, 0, pk, 0, tampered, 0, tampered.Length);
    }

    private static bool X25519Agreement()
    {
        var a = RandomNumberGenerator.GetBytes(X25519.ScalarSize);
        var b = RandomNumberGenerator.GetBytes(X25519.ScalarSize);
        var pubA = new byte[X25519.PointSize];
        var pubB = new byte[X25519.PointSize];
        X25519.ScalarMultBase(a, 0, pubA, 0);
        X25519.ScalarMultBase(b, 0, pubB, 0);

        var s1 = new byte[X25519.PointSize];
        var s2 = new byte[X25519.PointSize];
        return X25519.CalculateAgreement(a, 0, pubB, 0, s1, 0)
               && X25519.CalculateAgreement(b, 0, pubA, 0, s2, 0)
               && s1.AsSpan().SequenceEqual(s2);
    }

    private static bool EcdsaRoundTrip(ECCurve curve, HashAlgorithmName hash)
    {
        using var key = ECDsa.Create(curve);
        var sig = key.SignData(Message, hash);

        using var verifier = ECDsa.Create(key.ExportParameters(includePrivateParameters: false));
        return verifier.VerifyData(Message, sig, hash) && !verifier.VerifyData(Tampered(), sig, hash);
    }

    private static bool RsaRoundTrip()
    {
        using var key = RSA.Create(2048);
        var sig = key.SignData(Message, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);

        using var verifier = RSA.Create(key.ExportParameters(includePrivateParameters: false));
        return verifier.VerifyData(Message, sig, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1)
               && !verifier.VerifyData(Tampered(), sig, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);
    }

    private static bool HkdfDeterministic()
    {
        var ikm = RandomNumberGenerator.GetBytes(32);
        var salt = RandomNumberGenerator.GetBytes(32);
        var k1 = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, "sshpoc c2s"u8.ToArray());
        var k2 = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, "sshpoc c2s"u8.ToArray());
        var k3 = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, "sshpoc s2c"u8.ToArray());
        return k1.AsSpan().SequenceEqual(k2) && !k1.AsSpan().SequenceEqual(k3);
    }

    private static bool AesGcmRoundTrip()
    {
        using var aead = new AesGcm(RandomNumberGenerator.GetBytes(32), tagSizeInBytes: 16);
        return AeadRoundTrip(aead.Encrypt, aead.Decrypt);
    }

    private static SelfTestResult ChaChaCheck()
    {
        const string name = "chacha20-poly1305";
        if (!ChaCha20Poly1305.IsSupported)
        {
            return new SelfTestResult(name, SelfTestStatus.Unsupported, "not available on this platform; AES-256-GCM is used instead");
        }

        return Check(name, () =>
        {
            using var aead = new ChaCha20Poly1305(RandomNumberGenerator.GetBytes(32));
            return AeadRoundTrip(aead.Encrypt, aead.Decrypt);
        });
    }

    private delegate void AeadEncrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData);

    private delegate void AeadDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData);

    private static bool AeadRoundTrip(AeadEncrypt encrypt, AeadDecrypt decrypt)
    {
        var nonce = new byte[12];
        var ad = "seq=0"u8.ToArray();
        var ciphertext = new byte[Message.Length];
        var tag = new byte[16];
        encrypt(nonce, Message, ciphertext, tag, ad);

        var plaintext = new byte[Message.Length];
        decrypt(nonce, ciphertext, tag, plaintext, ad);
        if (!plaintext.AsSpan().SequenceEqual(Message))
        {
            return false;
        }

        ciphertext[0] ^= 0x01;
        try
        {
            decrypt(nonce, ciphertext, tag, plaintext, ad);
            return false;
        }
        catch (AuthenticationTagMismatchException)
        {
            return true;
        }
    }
}
