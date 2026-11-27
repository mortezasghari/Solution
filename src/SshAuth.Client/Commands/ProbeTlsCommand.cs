using System.CommandLine;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>sshpoc probe-tls host:port</c>: phase 0 diagnostic. Reports the TLS version and cipher suite
/// this platform negotiates, plus the server certificate's SHA-256 (the value later used for
/// channel binding). The certificate is deliberately NOT validated; never reuse this for real traffic.
/// </summary>
internal static class ProbeTlsCommand
{
    public static Command Create()
    {
        var endpoint = new Argument<string>("endpoint") { Description = "host:port, e.g. localhost:5001" };
        var command = new Command("probe-tls", "Diagnostic: show the negotiated TLS version (certificate NOT validated)") { endpoint };
        command.SetAction((parse, ct) => RunAsync(parse.GetValue(endpoint)!, ct));
        return command;
    }

    private static async Task<int> RunAsync(string endpoint, CancellationToken ct)
    {
        var separator = endpoint.LastIndexOf(':');
        if (separator <= 0 || !int.TryParse(endpoint.AsSpan(separator + 1), out var port))
        {
            await Console.Error.WriteLineAsync("endpoint must be host:port");
            return 2;
        }

        var host = endpoint[..separator];
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port, ct);

        byte[]? certHash = null;
#pragma warning disable CA5359 // Deliberate: diagnostic only reports what the server presents; it sends no data.
        await using var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, cert, _, _) =>
        {
            certHash = cert is null ? null : SHA256.HashData(cert.GetRawCertData());
            return true;
        });
#pragma warning restore CA5359

        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = host,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        }, ct);

        Console.WriteLine($"protocol:        {tls.SslProtocol}");
        Console.WriteLine($"cipher suite:    {tls.NegotiatedCipherSuite}");
        Console.WriteLine($"cert sha256:     {(certHash is null ? "(none)" : Convert.ToBase64String(certHash).TrimEnd('='))}");
        return 0;
    }
}
