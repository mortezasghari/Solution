using System.Globalization;

namespace SshAuth.Core.Protocol;

/// <summary>
/// The canonical <c>host:port</c> that every signed message and <c>known_hosts</c> line uses
/// (protocol.md §4.1): lowercase ASCII host, IPv6 in brackets, and always an explicit port, so
/// <c>LOCALHOST</c>, <c>localhost:443</c> and <c>https://localhost/</c> are the same authority.
/// </summary>
public static class Authority
{
    public const int DefaultHttpsPort = 443;

    /// <summary>The authority of an absolute <c>https://</c> URI.</summary>
    public static string FromUri(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException($"'{uri}' is not an absolute https:// URI", nameof(uri));
        }

        // Uri.Host is already bracketed for IPv6 and lowercase; Canonicalize re-checks both.
        return Canonicalize(uri.Host, uri.Port);
    }

    /// <summary>Canonicalizes a host (name, IPv4, or IPv6 with or without brackets) and port.</summary>
    public static string Canonicalize(string host, int port)
    {
        if (!TryCanonicalize(host, port, out var authority, out var error))
        {
            throw new ArgumentException(error, nameof(host));
        }

        return authority;
    }

    /// <summary>Parses a <c>Host</c> header value (<c>host</c>, <c>host:port</c>, <c>[v6]:port</c>); no port means 443.</summary>
    public static bool TryParseHostHeader(string? value, out string authority)
    {
        authority = string.Empty;
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        string host;
        var port = DefaultHttpsPort;
        if (value.StartsWith('['))
        {
            var close = value.IndexOf(']', StringComparison.Ordinal);
            if (close < 0)
            {
                return false;
            }

            host = value[..(close + 1)];
            var rest = value[(close + 1)..];
            if (rest.Length > 0 && (rest[0] != ':' || !TryParsePort(rest[1..], out port)))
            {
                return false;
            }
        }
        else
        {
            var colon = value.LastIndexOf(':');
            if (colon >= 0 && value.IndexOf(':', StringComparison.Ordinal) != colon)
            {
                return false; // an unbracketed IPv6 literal is ambiguous in a Host header
            }

            host = colon < 0 ? value : value[..colon];
            if (colon >= 0 && !TryParsePort(value[(colon + 1)..], out port))
            {
                return false;
            }
        }

        return TryCanonicalize(host, port, out authority, out _);
    }

    private static bool TryParsePort(string text, out int port) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out port) && text.Length <= 5;

    private static bool TryCanonicalize(string host, int port, out string authority, out string error)
    {
        authority = string.Empty;
        error = string.Empty;
        if (port is < 1 or > 65535)
        {
            error = $"port {port} is out of range";
            return false;
        }

        if (string.IsNullOrEmpty(host))
        {
            error = "host is empty";
            return false;
        }

        var lower = host.ToLowerInvariant();
        if (lower.StartsWith('[') != lower.EndsWith(']'))
        {
            error = $"host '{host}' has unbalanced brackets";
            return false;
        }

        var bare = lower.Trim('[', ']');
        if (bare.Contains(':', StringComparison.Ordinal))
        {
            // IPv6: hex digits, colons and an optional embedded IPv4; no zone ids (they're local to one machine).
            if (!bare.All(c => char.IsAsciiHexDigit(c) || c is ':' or '.') || !System.Net.IPAddress.TryParse(bare, out _))
            {
                error = $"host '{host}' is not a valid IPv6 address";
                return false;
            }

            authority = $"[{bare}]:{port.ToString(CultureInfo.InvariantCulture)}";
            return true;
        }

        if (lower.StartsWith('['))
        {
            error = $"host '{host}' is bracketed but not IPv6";
            return false;
        }

        // Names (and IPv4): ASCII letters, digits, '-' and '.'. Internationalized names must be given as punycode (xn--…).
        if (!lower.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '-' or '.') || lower.StartsWith('.') || lower.Contains("..", StringComparison.Ordinal))
        {
            error = $"host '{host}' must be an ASCII host name or IP address (use punycode for internationalized names)";
            return false;
        }

        authority = $"{lower.TrimEnd('.')}:{port.ToString(CultureInfo.InvariantCulture)}";
        return true;
    }
}
