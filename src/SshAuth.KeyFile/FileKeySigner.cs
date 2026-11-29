using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using SshAuth.Agent;
using SshAuth.Core.Ssh;
using BcEd25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

namespace SshAuth.KeyFile;

/// <summary>A key file that can't be used: wrong format, encrypted, corrupt, or unsafe permissions.</summary>
public sealed class KeyFileException : Exception
{
    public KeyFileException()
    {
    }

    public KeyFileException(string message)
        : base(message)
    {
    }

    public KeyFileException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Signs with an unencrypted OpenSSH private key file (<c>openssh-key-v1</c>, as written by
/// <c>ssh-keygen</c>). Passphrase-protected keys are refused: load those into ssh-agent instead
/// (architecture D2). Every loaded key is checked by signing and verifying with its public half.
/// </summary>
public sealed class FileKeySigner : ISshSigner, IDisposable
{
    private const string ArmorBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    private const string ArmorEnd = "-----END OPENSSH PRIVATE KEY-----";
    private const int BlockSize = 8; // cipher "none"

    private static ReadOnlySpan<byte> Magic => "openssh-key-v1\0"u8;

    private readonly PrivateKey _key;

    private FileKeySigner(PrivateKey key, string comment)
    {
        _key = key;
        Comment = comment;
    }

    public SshPublicKey PublicKey => _key.PublicKey;

    public string Comment { get; }

    /// <summary>
    /// Loads a key file. On Unix the file must not be accessible by group or others, as OpenSSH requires.
    /// </summary>
    public static FileKeySigner Load(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!File.Exists(path))
        {
            throw new KeyFileException($"key file '{path}' not found");
        }

        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(path);
            const UnixFileMode groupOrOther = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                                              | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            if ((mode & groupOrOther) != 0)
            {
                throw new KeyFileException($"permissions {Convert.ToString((int)mode, 8).PadLeft(4, '0')} for '{path}' are too open: the key must be accessible only by you (chmod 600)");
            }
        }

        return Parse(File.ReadAllText(path), path);
    }

    /// <summary>Parses the armored file contents. <paramref name="source"/> is only used in error messages.</summary>
    public static FileKeySigner Parse(string armored, string source = "key")
    {
        ArgumentNullException.ThrowIfNull(armored);
        try
        {
            return ParseCore(Dearmor(armored), source);
        }
        catch (SshFormatException ex)
        {
            throw new KeyFileException($"{source}: malformed OpenSSH private key: {ex.Message}", ex);
        }
    }

    public ValueTask<SshSignature> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_key.Sign(data.Span));

    public void Dispose() => _key.Dispose();

    private static byte[] Dearmor(string armored)
    {
        var text = armored.Trim();
        if (!text.StartsWith(ArmorBegin, StringComparison.Ordinal) || !text.EndsWith(ArmorEnd, StringComparison.Ordinal))
        {
            throw new KeyFileException(text.Contains("BEGIN", StringComparison.Ordinal)
                ? "not an OpenSSH-format private key (PEM/PKCS#8 keys aren't supported; convert with 'ssh-keygen -p -f <file>')"
                : "not an OpenSSH private key file");
        }

        try
        {
            return Convert.FromBase64String(text[ArmorBegin.Length..^ArmorEnd.Length]);
        }
        catch (FormatException ex)
        {
            throw new KeyFileException("invalid base64 in OpenSSH private key", ex);
        }
    }

    private static FileKeySigner ParseCore(byte[] data, string source)
    {
        var reader = new SshReader(data);
        if (!reader.ReadRaw(Magic.Length).SequenceEqual(Magic))
        {
            throw new KeyFileException($"{source}: missing openssh-key-v1 header");
        }

        var cipher = reader.ReadUtf8();
        var kdf = reader.ReadUtf8();
        var kdfOptions = reader.ReadString();
        if (cipher != "none")
        {
            throw new KeyFileException($"{source}: key is passphrase-protected (cipher '{cipher}'); add it to ssh-agent and use the agent instead");
        }

        if (kdf != "none" || !kdfOptions.IsEmpty)
        {
            throw new KeyFileException($"{source}: unencrypted key with a key derivation function ('{kdf}') is malformed");
        }

        var count = reader.ReadUInt32();
        if (count != 1)
        {
            throw new KeyFileException($"{source}: files with {count} keys aren't supported (expected 1)");
        }

        var outerPublic = SshPublicKey.ParseBlob(reader.ReadString());
        var section = reader.ReadString();
        reader.EnsureAtEnd();
        if (section.Length % BlockSize != 0)
        {
            throw new KeyFileException($"{source}: private section length {section.Length} isn't a multiple of {BlockSize}");
        }

        var priv = new SshReader(section);
        if (priv.ReadUInt32() != priv.ReadUInt32())
        {
            throw new KeyFileException($"{source}: check bytes differ (corrupt file, or decrypted with the wrong passphrase)");
        }

        var type = priv.ReadUtf8();
        PrivateKey key = type switch
        {
            SshKeyTypes.Ed25519 => Ed25519Key.Read(ref priv),
            SshKeyTypes.EcdsaP256 or SshKeyTypes.EcdsaP384 or SshKeyTypes.EcdsaP521 => EcdsaKey.Read(type, ref priv),
            SshKeyTypes.Rsa => RsaKey.Read(ref priv),
            _ => throw new KeyFileException($"{source}: unsupported private key type '{type}'"),
        };

        try
        {
            var comment = Encoding.UTF8.GetString(priv.ReadString());
            CheckPadding(ref priv, source);

            if (!key.PublicKey.Equals(outerPublic))
            {
                throw new KeyFileException($"{source}: the private key's public part doesn't match the file's public key");
            }

            // Proves the private scalar/exponent actually belongs to the public key. Some backends
            // (Apple) throw instead of producing a bad signature when the private key is inconsistent.
            var probe = RandomNumberGenerator.GetBytes(32);
            bool matches;
            try
            {
                matches = key.PublicKey.Verify(probe, key.Sign(probe));
            }
            catch (CryptographicException ex)
            {
                throw new KeyFileException($"{source}: the private key doesn't match its public key ({ex.Message})", ex);
            }

            if (!matches)
            {
                throw new KeyFileException($"{source}: the private key doesn't match its public key");
            }

            return new FileKeySigner(key, comment);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static void CheckPadding(ref SshReader reader, string source)
    {
        // OpenSSH pads with 1, 2, 3, ... and checks it on load.
        for (byte expected = 1; !reader.IsAtEnd; expected++)
        {
            if (reader.ReadByte() != expected)
            {
                throw new KeyFileException($"{source}: invalid padding in private section");
            }
        }
    }

    private static byte[] LeftPad(ReadOnlySpan<byte> value, int length)
    {
        if (value.Length > length)
        {
            throw new KeyFileException($"private key component of {value.Length} bytes exceeds {length}");
        }

        var result = new byte[length];
        value.CopyTo(result.AsSpan(length - value.Length));
        return result;
    }

    private abstract class PrivateKey : IDisposable
    {
        public abstract SshPublicKey PublicKey { get; }

        public abstract SshSignature Sign(ReadOnlySpan<byte> data);

        public abstract void Dispose();
    }

    private sealed class Ed25519Key : PrivateKey
    {
        private readonly byte[] _seed;

        private Ed25519Key(byte[] seed, Ed25519PublicKey publicKey)
        {
            _seed = seed;
            PublicKey = publicKey;
        }

        public override SshPublicKey PublicKey { get; }

        public static Ed25519Key Read(ref SshReader reader)
        {
            var pk = reader.ReadString();
            var sk = reader.ReadString();
            if (pk.Length != BcEd25519.PublicKeySize || sk.Length != BcEd25519.SecretKeySize + BcEd25519.PublicKeySize)
            {
                throw new KeyFileException("ed25519 private key has the wrong length");
            }

            // OpenSSH stores seed || public key; both copies of the public key must agree.
            if (!sk[BcEd25519.SecretKeySize..].SequenceEqual(pk))
            {
                throw new KeyFileException("ed25519 private key's embedded public key doesn't match");
            }

            var seed = sk[..BcEd25519.SecretKeySize].ToArray();
            var derived = new byte[BcEd25519.PublicKeySize];
            BcEd25519.GeneratePublicKey(seed, 0, derived, 0);
            if (!derived.AsSpan().SequenceEqual(pk))
            {
                CryptographicOperations.ZeroMemory(seed);
                throw new KeyFileException("ed25519 private key doesn't match its public key");
            }

            return new Ed25519Key(seed, Ed25519PublicKey.FromRaw(pk));
        }

        public override SshSignature Sign(ReadOnlySpan<byte> data)
        {
            var message = data.ToArray();
            var signature = new byte[BcEd25519.SignatureSize];
            BcEd25519.Sign(_seed, 0, message, 0, message.Length, signature, 0);
            return new SshSignature(SshKeyTypes.Ed25519, signature);
        }

        public override void Dispose() => CryptographicOperations.ZeroMemory(_seed);
    }

    private sealed class EcdsaKey : PrivateKey
    {
        private readonly ECDsa _ecdsa;
        private readonly EcdsaPublicKey _publicKey;

        private EcdsaKey(ECDsa ecdsa, EcdsaPublicKey publicKey)
        {
            _ecdsa = ecdsa;
            _publicKey = publicKey;
        }

        public override SshPublicKey PublicKey => _publicKey;

        public static EcdsaKey Read(string type, ref SshReader reader)
        {
            var curve = reader.ReadUtf8();
            var q = reader.ReadString();
            var d = reader.ReadMpint();

            var publicKey = (EcdsaPublicKey)SshPublicKey.ParseBlob(new SshWriter().WriteUtf8(type).WriteUtf8(curve).WriteString(q).ToArray());
            var fieldBytes = publicKey.FieldSizeBytes;
            var parameters = new ECParameters
            {
                Curve = publicKey.CurveName switch
                {
                    "nistp256" => ECCurve.NamedCurves.nistP256,
                    "nistp384" => ECCurve.NamedCurves.nistP384,
                    _ => ECCurve.NamedCurves.nistP521,
                },
                Q = new ECPoint { X = q.Slice(1, fieldBytes).ToArray(), Y = q.Slice(1 + fieldBytes, fieldBytes).ToArray() },
                D = LeftPad(d, fieldBytes),
            };

            try
            {
                return new EcdsaKey(ECDsa.Create(parameters), publicKey);
            }
            catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
            {
                throw new KeyFileException($"invalid {publicKey.CurveName} private key: {ex.Message}", ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(parameters.D);
            }
        }

        public override SshSignature Sign(ReadOnlySpan<byte> data)
        {
            var p1363 = _ecdsa.SignData(data, _publicKey.HashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return new SshSignature(_publicKey.KeyType, EcdsaPublicKey.P1363ToSsh(p1363));
        }

        public override void Dispose() => _ecdsa.Dispose();
    }

    private sealed class RsaKey : PrivateKey
    {
        private readonly RSA _rsa;

        private RsaKey(RSA rsa, RsaPublicKey publicKey)
        {
            _rsa = rsa;
            PublicKey = publicKey;
        }

        public override SshPublicKey PublicKey { get; }

        public static RsaKey Read(ref SshReader reader)
        {
            // OpenSSH order: n, e, d, iqmp (q^-1 mod p), p, q.
            var n = reader.ReadMpint();
            var e = reader.ReadMpint();
            var d = reader.ReadMpint();
            var iqmp = reader.ReadMpint();
            var p = reader.ReadMpint();
            var q = reader.ReadMpint();

            var publicKey = RsaPublicKey.FromParameters(new RSAParameters { Modulus = n.ToArray(), Exponent = e.ToArray() });
            var modulusLength = n.Length;
            var halfLength = (modulusLength + 1) / 2;

            var nValue = new BigInteger(n, isUnsigned: true, isBigEndian: true);
            var eValue = new BigInteger(e, isUnsigned: true, isBigEndian: true);
            var dValue = new BigInteger(d, isUnsigned: true, isBigEndian: true);
            var pValue = new BigInteger(p, isUnsigned: true, isBigEndian: true);
            var qValue = new BigInteger(q, isUnsigned: true, isBigEndian: true);
            var iqmpValue = new BigInteger(iqmp, isUnsigned: true, isBigEndian: true);
            if (pValue <= BigInteger.One || qValue <= BigInteger.One)
            {
                throw new KeyFileException("rsa private key has invalid primes");
            }

            // Check consistency explicitly. Backends differ in which components they use (Windows CNG
            // signs from p and q and ignores d), so a sign-and-verify probe alone would accept a
            // corrupt d on one OS and reject it on another.
            var lambda = (pValue - 1) / BigInteger.GreatestCommonDivisor(pValue - 1, qValue - 1) * (qValue - 1);
            if (pValue * qValue != nValue
                || (qValue * iqmpValue) % pValue != BigInteger.One
                || (eValue * dValue) % lambda != BigInteger.One)
            {
                throw new KeyFileException("rsa private key components are inconsistent (n != p*q, bad iqmp, or bad d)");
            }

            var parameters = new RSAParameters
            {
                Modulus = n.ToArray(),
                Exponent = e.ToArray(),
                D = LeftPad(d, modulusLength),
                P = LeftPad(p, halfLength),
                Q = LeftPad(q, halfLength),
                DP = LeftPad((dValue % (pValue - 1)).ToByteArray(isUnsigned: true, isBigEndian: true), halfLength),
                DQ = LeftPad((dValue % (qValue - 1)).ToByteArray(isUnsigned: true, isBigEndian: true), halfLength),
                InverseQ = LeftPad(iqmp, halfLength),
            };

            try
            {
                return new RsaKey(RSA.Create(parameters), publicKey);
            }
            catch (CryptographicException ex)
            {
                throw new KeyFileException($"invalid rsa private key: {ex.Message}", ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(parameters.D);
                CryptographicOperations.ZeroMemory(parameters.P);
                CryptographicOperations.ZeroMemory(parameters.Q);
                CryptographicOperations.ZeroMemory(parameters.DP);
                CryptographicOperations.ZeroMemory(parameters.DQ);
            }
        }

        public override SshSignature Sign(ReadOnlySpan<byte> data) =>
            new(SshKeyTypes.RsaSha512, _rsa.SignData(data.ToArray(), HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1));

        public override void Dispose() => _rsa.Dispose();
    }
}
