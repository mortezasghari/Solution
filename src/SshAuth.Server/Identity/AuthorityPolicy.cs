using System.Globalization;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Options;
using SshAuth.Core.Protocol;

namespace SshAuth.Server.Identity;

/// <summary>
/// Which authorities this server vouches for with its host key (protocol.md §4.2). The host key
/// signs only names the operator configured (<c>SshAuth:PublicAuthorities</c>) or, by default,
/// the addresses Kestrel is bound to. Anything else gets <c>421 Misdirected Request</c>.
/// </summary>
public sealed class AuthorityPolicy(IOptions<SshAuthServerOptions> options, IServer server)
{
    private static readonly string[] Wildcards = ["0.0.0.0", "[::]", "*", "+"];
    private HashSet<string>? _allowed;

    public IReadOnlySet<string> Allowed => _allowed ??= Build();

    public bool IsAllowed(string authority) => Allowed.Contains(authority);

    private HashSet<string> Build()
    {
        var configured = options.Value.PublicAuthorities;
        if (configured is { Length: > 0 })
        {
            return [.. configured.Select(Parse)];
        }

        var allowed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var address in server.Features.Get<IServerAddressesFeature>()?.Addresses ?? [])
        {
            // Kestrel reports e.g. "https://127.0.0.1:43211" or "https://localhost:5001".
            var uri = new Uri(address.Replace("://*", "://wildcard", StringComparison.Ordinal).Replace("://+", "://wildcard", StringComparison.Ordinal));
            var host = address.Contains("://*", StringComparison.Ordinal) || address.Contains("://+", StringComparison.Ordinal) ? "*" : uri.Host;
            if (Wildcards.Contains(host))
            {
                continue; // a wildcard binding names no host; configure PublicAuthorities instead
            }

            allowed.Add(Authority.Canonicalize(host, uri.Port));
            if (host == "localhost")
            {
                allowed.Add(Authority.Canonicalize("127.0.0.1", uri.Port));
                allowed.Add(Authority.Canonicalize("[::1]", uri.Port));
            }
        }

        return allowed;
    }

    private static string Parse(string value) =>
        Authority.TryParseHostHeader(value, out var authority)
            ? authority
            : throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"SshAuth:PublicAuthorities entry '{value}' is not a valid host[:port]"));
}
