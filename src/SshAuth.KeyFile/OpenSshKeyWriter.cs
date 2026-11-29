using System.Security.Cryptography;
using System.Text;
using SshAuth.Core.Ssh;
using BcEd25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

namespace SshAuth.KeyFile;

/// <summary>
/// Writes unencrypted <c>openssh-key-v1</c> files, byte-compatible with <c>ssh-keygen -N ""</c>.
/// Only Ed25519, which is all the server's host key needs (roadmap 3.2).
/// </summary>
public static class OpenSshKeyWriter
{
    private const string ArmorBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    private const string ArmorEnd = "-----END OPENSSH PRIVATE KEY-----";
    private const int ArmorLineLength = 70;
    private const int BlockSize = 8; // cipher "none"

    /// <summary>Generates a new Ed25519 key and returns the armored private key file and its public key.</summary>
    public static (string PrivateKeyFile, SshPublicKey PublicKey) GenerateEd25519(string comment)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        try
        {
            return Ed25519(seed, comment);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Writes the file for a given 32-byte Ed25519 seed.</summary>
    public static (string PrivateKeyFile, SshPublicKey PublicKey) Ed25519(ReadOnlySpan<byte> seed, string comment)
    {
        if (seed.Length != 32)
        {
            throw new ArgumentException("an Ed25519 seed is 32 bytes", nameof(seed));
        }

        ArgumentNullException.ThrowIfNull(comment);
        var publicKey = new byte[32];
        var seedCopy = seed.ToArray();
        var secret = new byte[64]; // OpenSSH stores seed || public
        try
        {
            BcEd25519.GeneratePublicKey(seedCopy, 0, publicKey, 0);
            seedCopy.CopyTo(secret, 0);
            publicKey.CopyTo(secret, 32);

            var publicBlob = new SshWriter().WriteUtf8(SshKeyTypes.Ed25519).WriteString(publicKey).ToArray();
            var check = RandomNumberGenerator.GetBytes(4);

            var section = new SshWriter()
                .WriteRaw(check).WriteRaw(check)
                .WriteUtf8(SshKeyTypes.Ed25519)
                .WriteString(publicKey)
                .WriteString(secret)
                .WriteUtf8(comment);
            for (byte pad = 1; section.Length % BlockSize != 0; pad++)
            {
                section.WriteByte(pad);
            }

            var sectionBytes = section.ToArray();
            var body = new SshWriter()
                .WriteRaw("openssh-key-v1\0"u8)
                .WriteUtf8("none")
                .WriteUtf8("none")
                .WriteString(ReadOnlySpan<byte>.Empty)
                .WriteUInt32(1)
                .WriteString(publicBlob)
                .WriteString(sectionBytes)
                .ToArray();
            CryptographicOperations.ZeroMemory(sectionBytes);

            return (Armor(body), SshPublicKey.ParseBlob(publicBlob));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedCopy);
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static string Armor(byte[] body)
    {
        var base64 = Convert.ToBase64String(body);
        var sb = new StringBuilder().Append(ArmorBegin).Append('\n');
        for (var i = 0; i < base64.Length; i += ArmorLineLength)
        {
            sb.Append(base64, i, Math.Min(ArmorLineLength, base64.Length - i)).Append('\n');
        }

        return sb.Append(ArmorEnd).Append('\n').ToString();
    }

    /// <summary>
    /// Creates <paramref name="path"/> with the content, failing if it already exists. On Unix the
    /// file is created with mode 0600 from the start, so the key is never readable by others, even briefly.
    /// </summary>
    public static void WriteNewPrivateFile(string path, string content)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var stream = new FileStream(path, options);
        stream.Write(Encoding.UTF8.GetBytes(content));
    }
}
