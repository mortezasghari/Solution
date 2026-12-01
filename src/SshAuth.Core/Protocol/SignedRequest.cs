using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace SshAuth.Core.Protocol;

/// <summary>
/// The <c>Authorization: SshSig …</c> parameters (protocol.md §3.2). <see cref="KeyId"/> is only a
/// lookup hint: the key that counts is the one stored on the account (§1.3 rule 3).
/// </summary>
/// <param name="Sig">Base64 of the binary SSHSIG container.</param>
public sealed record SshSigHeader(string KeyId, long Ts, string Nonce, string Sig);

/// <summary>
/// Request signing, <c>sshpoc-request-v1</c> (protocol.md §3). Shared by the client, which signs, and
/// the server, which rebuilds the same string and verifies it.
/// </summary>
public static class SignedRequest
{
    public const string Namespace = "sshpoc-request-v1";

    /// <summary>The <c>Authorization</c> scheme. Compared case-insensitively, like every HTTP auth scheme (RFC 9110 §11.1).</summary>
    public const string Scheme = "SshSig";

    public const int NonceLength = 16;

    /// <summary>Whether an <c>Authorization</c> value uses the SshSig scheme (case-insensitive), well-formed or not.</summary>
    public static bool HasScheme(string? authorization) =>
        authorization is not null
        && authorization.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase)
        && (authorization.Length == Scheme.Length || authorization[Scheme.Length] == ' ');

    /// <summary>
    /// The canonical request (§3.1): eight <c>\n</c>-joined lines, no trailing newline. The method is
    /// uppercased and the authority canonicalized (lowercase, explicit port); the target is used exactly
    /// as given, still percent-encoded. A field containing a line break is refused, since it would let one
    /// request's lines be read as another's.
    /// </summary>
    public static string Build(string method, string authority, string rawTarget, long ts, string nonce, string bodySha256, string tlsCertSha256)
    {
        ArgumentException.ThrowIfNullOrEmpty(method);
        ArgumentException.ThrowIfNullOrEmpty(rawTarget);
        ArgumentException.ThrowIfNullOrEmpty(nonce);
        ArgumentException.ThrowIfNullOrEmpty(bodySha256);
        ArgumentException.ThrowIfNullOrEmpty(tlsCertSha256);
        if (!Authority.TryParseHostHeader(authority, out var canonical))
        {
            throw new ArgumentException($"'{authority}' is not a valid host[:port]", nameof(authority));
        }

        string[] fields = [method, rawTarget, nonce, bodySha256, tlsCertSha256];
        if (fields.Any(f => f.AsSpan().ContainsAny('\r', '\n')))
        {
            throw new ArgumentException("a canonical request field contains a line break");
        }

        return string.Join('\n',
            Namespace,
            method.ToUpperInvariant(),
            canonical,
            rawTarget,
            ts.ToString(CultureInfo.InvariantCulture),
            nonce,
            bodySha256,
            tlsCertSha256);
    }

    /// <summary>The SSHSIG message: the UTF-8 bytes of <see cref="Build"/>.</summary>
    public static byte[] BuildMessage(string method, string authority, string rawTarget, long ts, string nonce, string bodySha256, string tlsCertSha256) =>
        Encoding.UTF8.GetBytes(Build(method, authority, rawTarget, ts, nonce, bodySha256, tlsCertSha256));

    /// <summary><c>base64_nopad(SHA256(body))</c>; an empty body hashes the empty string.</summary>
    public static string BodySha256(ReadOnlySpan<byte> body) => Ssh.Base64.EncodeNoPadding(SHA256.HashData(body));

    /// <summary>16 random bytes, base64url without padding.</summary>
    public static string NewNonce() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(NonceLength));

    /// <summary>True for exactly 16 bytes in canonical base64url without padding.</summary>
    public static bool IsValidNonce(string? nonce) => Base64UrlToken.IsValid(nonce, NonceLength);

    /// <summary><c>SshSig keyid="…", ts="…", nonce="…", sig="…"</c>.</summary>
    public static string FormatHeader(SshSigHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        return string.Create(CultureInfo.InvariantCulture, $"{Scheme} keyid=\"{header.KeyId}\", ts=\"{header.Ts}\", nonce=\"{header.Nonce}\", sig=\"{header.Sig}\"");
    }

    /// <summary>
    /// Parses a full <c>Authorization</c> value. Strict: exactly the four parameters, each once, quoted,
    /// in any order; values can't contain quotes or backslashes; <c>ts</c> is plain decimal digits.
    /// </summary>
    public static bool TryParseHeader(string? value, out SshSigHeader header)
    {
        header = null!;
        if (value is null || value.Length > 16 * 1024 || !value.StartsWith(Scheme + " ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in value[(Scheme.Length + 1)..].Split(','))
        {
            var item = part.Trim(' ');
            var equals = item.IndexOf('=', StringComparison.Ordinal);
            if (equals <= 0)
            {
                return false;
            }

            var name = item[..equals];
            var quoted = item[(equals + 1)..];
            if (quoted.Length < 2 || quoted[0] != '"' || quoted[^1] != '"')
            {
                return false;
            }

            var inner = quoted[1..^1];
            if (inner.Length == 0 || inner.AsSpan().ContainsAny('"', '\\') || !parameters.TryAdd(name, inner))
            {
                return false;
            }
        }

        if (parameters.Count != 4
            || !parameters.TryGetValue("keyid", out var keyId)
            || !parameters.TryGetValue("ts", out var tsText)
            || !parameters.TryGetValue("nonce", out var nonce)
            || !parameters.TryGetValue("sig", out var sig)
            || tsText.Length > 18
            || !long.TryParse(tsText, NumberStyles.None, CultureInfo.InvariantCulture, out var ts))
        {
            return false;
        }

        header = new SshSigHeader(keyId, ts, nonce, sig);
        return true;
    }
}

/// <summary>
/// Adding a key: the proof of possession, <c>sshpoc-enroll-v1</c> (protocol.md §8), signed with the new
/// key over the account it's being added to, the server, and the server's TLS certificate.
/// </summary>
public static class KeyEnrollment
{
    public const string Namespace = "sshpoc-enroll-v1";

    /// <summary>RSA keys below this are refused (§8 rule 4).</summary>
    public const int MinimumRsaBits = 2048;

    /// <param name="publicKeyText">The key's text form without a comment: <c>type base64</c>.</param>
    public static byte[] BuildMessage(string authority, string accountId, string publicKeyText, long ts, string nonce, string tlsCertSha256)
    {
        if (!Authority.TryParseHostHeader(authority, out var canonical))
        {
            throw new ArgumentException($"'{authority}' is not a valid host[:port]", nameof(authority));
        }

        string[] fields = [accountId, publicKeyText, nonce, tlsCertSha256];
        if (fields.Any(f => string.IsNullOrEmpty(f) || f.AsSpan().ContainsAny('\r', '\n')))
        {
            throw new ArgumentException("an enrollment field is empty or contains a line break");
        }

        return Encoding.UTF8.GetBytes(string.Join('\n', Namespace, canonical, accountId, publicKeyText, ts.ToString(CultureInfo.InvariantCulture), nonce, tlsCertSha256));
    }
}

/// <summary>Random tokens on the wire: base64url, no padding, a fixed number of bytes.</summary>
internal static class Base64UrlToken
{
    public static bool IsValid(string? token, int byteLength)
    {
        if (token is null || token.Length != Base64Url.GetEncodedLength(byteLength))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[byteLength + 3];
        try
        {
            // "Try" only covers the destination size: invalid characters throw.
            return Base64Url.TryDecodeFromChars(token, bytes, out var written)
                   && written == byteLength
                   && Base64Url.EncodeToString(bytes[..written]) == token; // rejects non-canonical trailing bits
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
