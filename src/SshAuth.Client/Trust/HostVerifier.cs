using System.Net.Http.Json;
using System.Security.Authentication;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;

namespace SshAuth.Client.Trust;

/// <summary>What the client learned from a successful host proof: the only certificate it will accept for the authority.</summary>
internal sealed record ServerPin(string Authority, SshPublicKey HostKey, string CertSha256);

/// <summary>Asked when a host isn't in <c>known_hosts</c> yet (trust on first use).</summary>
internal interface IHostKeyPrompt
{
    Task<bool> ConfirmNewHostAsync(string authority, SshPublicKey hostKey, CancellationToken cancellationToken);
}

/// <summary>The server's identity couldn't be established. The message is meant for the user.</summary>
internal class HostVerificationException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The authority is known with a different host key, as in ssh's "REMOTE HOST IDENTIFICATION HAS CHANGED".</summary>
internal sealed class HostKeyMismatchException(string authority, SshPublicKey presented, IReadOnlyList<KnownHostEntry> known, string knownHostsPath)
    : HostVerificationException($"host key for {authority} has changed")
{
    public string Authority { get; } = authority;

    public SshPublicKey Presented { get; } = presented;

    public IReadOnlyList<KnownHostEntry> Known { get; } = known;

    public string KnownHostsPath { get; } = knownHostsPath;
}

/// <summary>The server couldn't be reached or answered with something that isn't a host proof.</summary>
internal sealed class HostUnreachableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Runs the host proof (protocol.md §4): authenticates the server by its SSH host key and returns the
/// TLS certificate hash to pin. Nothing but the random challenge is sent before the proof succeeds.
/// </summary>
internal static class HostVerifier
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public static async Task<ServerPin> ProveAsync(Uri server, KnownHostsStore knownHosts, IHostKeyPrompt prompt, CancellationToken cancellationToken)
    {
        var authority = Authority.FromUri(server);
        var (response, seenCertificates) = await RequestProofAsync(server, cancellationToken);

        // The signature must cover the certificate of the connection it travelled on. With one
        // connection per probe there is exactly one; more would mean we can't tell which was signed.
        if (seenCertificates.Count != 1)
        {
            throw new HostVerificationException($"the host proof used {seenCertificates.Count} TLS connections with different certificates; refusing to guess which one is genuine");
        }

        var certSha256 = seenCertificates[0];
        if (!SshPublicKey.TryParseText(response.HostKey, out var hostKey, out _) || hostKey is not Ed25519PublicKey)
        {
            throw new HostVerificationException($"the server's host key isn't an ssh-ed25519 key ('{Truncate(response.HostKey)}'); only Ed25519 host keys are supported");
        }

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(response.Sig);
        }
        catch (FormatException ex)
        {
            throw new HostVerificationException("the host proof signature isn't valid base64", ex);
        }

        var verification = SshSig.Verify(signature, HostProof.BuildMessage(authority, response.Challenge, certSha256), HostProof.Namespace, hostKey);
        if (!verification.IsValid)
        {
            var hint = response.CertSha256 != certSha256
                ? $" The server says it presents TLS certificate {response.CertSha256}, but this connection saw {certSha256}: something between you and the server may be intercepting TLS."
                : string.Empty;
            throw new HostVerificationException($"the host proof for {authority} doesn't verify ({verification}).{hint}");
        }

        var check = knownHosts.Check(authority, hostKey);
        switch (check.Status)
        {
            case HostKeyStatus.Match:
                break;
            case HostKeyStatus.Mismatch:
                throw new HostKeyMismatchException(authority, hostKey, check.KnownEntries, knownHosts.Path);
            default:
                if (!await prompt.ConfirmNewHostAsync(authority, hostKey, cancellationToken))
                {
                    throw new HostVerificationException($"host key for {authority} was not accepted");
                }

                knownHosts.Add(authority, hostKey);
                break;
        }

        return new ServerPin(authority, hostKey, certSha256);
    }

    private sealed record ProofResult(string HostKey, string Sig, string CertSha256, string Challenge);

    private static async Task<(ProofResult Response, IReadOnlyList<string> SeenCertificates)> RequestProofAsync(Uri server, CancellationToken cancellationToken)
    {
        var seen = new List<string>();
        using var handler = new SocketsHttpHandler
        {
            // One connection, so the certificate we record is the one the proof was made over.
            MaxConnectionsPerServer = 1,
            ConnectTimeout = Timeout,
            SslOptions =
            {
                // Any certificate is accepted *for this request only*: it carries nothing but a random
                // challenge, and the answer is trusted only if the host key signs this certificate's hash.
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    if (certificate is null)
                    {
                        return false;
                    }

                    var hash = TlsCertificateHash.Compute(certificate.GetRawCertData());
                    lock (seen)
                    {
                        if (!seen.Contains(hash))
                        {
                            seen.Add(hash);
                        }
                    }

                    return true;
                },
            },
        };
        using var http = new HttpClient(handler) { BaseAddress = server, Timeout = Timeout };

        var challenge = HostProof.NewChallenge();
        HostProofResponse? body;
        try
        {
            using var response = await http.PostAsync(
                HostProof.Path.TrimStart('/'),
                JsonContent.Create(new HostProofRequest(challenge), ContractsJsonContext.Default.HostProofRequest),
                cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                throw new HostUnreachableException($"{server} answered the host proof with HTTP {(int)response.StatusCode} {response.ReasonPhrase}{await ErrorDetailAsync(response, cancellationToken)}");
            }

            body = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.HostProofResponse, cancellationToken);
        }
        catch (HttpRequestException ex)
        {
            throw new HostUnreachableException($"can't connect to {server}: {ex.InnerException?.Message ?? ex.Message}", ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new HostUnreachableException($"{server} didn't answer within {Timeout.TotalSeconds:0} s", ex);
        }
        catch (System.Text.Json.JsonException ex)
        {
            throw new HostUnreachableException($"{server} didn't return a host proof", ex);
        }

        if (body is null)
        {
            throw new HostUnreachableException($"{server} returned an empty host proof");
        }

        lock (seen)
        {
            return (new ProofResult(body.HostKey, body.Sig, body.CertSha256, challenge), seen.ToList());
        }
    }

    private static async Task<string> ErrorDetailAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            var error = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.ErrorResponse, cancellationToken);
            return error?.Error is { Length: > 0 } text ? $": {text}" : string.Empty;
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or NotSupportedException or InvalidOperationException)
        {
            return string.Empty;
        }
    }

    private static string Truncate(string? value) => value is null ? "" : value.Length > 40 ? value[..40] + "…" : value;
}
