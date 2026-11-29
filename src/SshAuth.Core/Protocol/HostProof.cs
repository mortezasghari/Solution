using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using SshAuth.Core.Ssh;

namespace SshAuth.Core.Protocol;

/// <summary>The server host proof (protocol.md §4), shared by the server that signs it and the client that checks it.</summary>
public static class HostProof
{
    public const string Namespace = "sshpoc-host-v1";

    public const string Path = "/.well-known/sshpoc/host-proof";

    public const int ChallengeLength = 32;

    /// <summary>A fresh random challenge, base64url without padding.</summary>
    public static string NewChallenge() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(ChallengeLength));

    /// <summary>True for exactly 32 bytes in canonical base64url without padding.</summary>
    public static bool IsValidChallenge(string? challenge)
    {
        if (challenge is null || challenge.Length != Base64Url.GetEncodedLength(ChallengeLength))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[ChallengeLength + 3];
        try
        {
            // "Try" only covers the destination size: invalid characters throw.
            return Base64Url.TryDecodeFromChars(challenge, bytes, out var written)
                   && written == ChallengeLength
                   && Base64Url.EncodeToString(bytes[..written]) == challenge; // rejects non-canonical trailing bits
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>The signed message: four <c>\n</c>-joined lines, no trailing newline.</summary>
    public static byte[] BuildMessage(string authority, string challenge, string tlsCertSha256) =>
        Encoding.UTF8.GetBytes($"{Namespace}\n{authority}\n{challenge}\n{tlsCertSha256}");
}

/// <summary><c>tls-cert-sha256</c>: base64 (no padding) of SHA-256 over the DER leaf certificate (protocol.md §3.1).</summary>
public static class TlsCertificateHash
{
    public static string Compute(ReadOnlySpan<byte> der) => Ssh.Base64.EncodeNoPadding(SHA256.HashData(der));
}
