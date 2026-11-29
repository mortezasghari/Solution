using System.CommandLine;
using System.Net.Http.Json;
using SshAuth.Agent;
using SshAuth.Client.Trust;
using SshAuth.Contracts;
using SshAuth.Core.Ssh;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>sshpoc connect [--server URL] [--known-hosts FILE] [--accept-new]</c> (roadmap 3.6): runs the
/// host proof, pins the certificate, and checks the pin with a request over it.
/// Exit codes: 0 verified, 1 host verification failed or declined, 2 the server couldn't be reached.
/// </summary>
internal static class ConnectCommand
{
    public const string DefaultServer = "https://localhost:5001";

    public static Command Create()
    {
        var server = new Option<string>("--server") { Description = "Server URL", DefaultValueFactory = _ => DefaultServer };
        var knownHosts = new Option<string?>("--known-hosts") { Description = "known_hosts file (default: <config dir>/known_hosts)" };
        var acceptNew = new Option<bool>("--accept-new") { Description = "Add unknown hosts without asking (like StrictHostKeyChecking=accept-new); a changed key is still refused" };
        var command = new Command("connect", "Verify the server's SSH host key and pin its TLS certificate") { server, knownHosts, acceptNew };

        command.SetAction(async (parse, ct) =>
        {
            var request = new ConnectRequest(
                parse.GetValue(server)!,
                parse.GetValue(knownHosts) ?? ClientPaths.ForCurrentUser().KnownHostsFile,
                parse.GetValue(acceptNew));
            IHostKeyPrompt prompt = request.AcceptNew ? new AcceptNewPrompt(Console.Error)
                : !Console.IsInputRedirected ? new ConsolePrompt(Console.In, Console.Error)
                : new NoTerminalPrompt(Console.Error);
            return await RunAsync(request, prompt, Console.Out, Console.Error, ct);
        });
        return command;
    }

    internal sealed record ConnectRequest(string Server, string KnownHostsFile, bool AcceptNew);

    internal static async Task<int> RunAsync(ConnectRequest request, IHostKeyPrompt prompt, TextWriter stdout, TextWriter stderr, CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(request.Server, UriKind.Absolute, out var server) || server.Scheme != Uri.UriSchemeHttps)
        {
            await stderr.WriteLineAsync($"--server must be an https:// URL, got '{request.Server}'");
            return 2;
        }

        var knownHosts = new KnownHostsStore(request.KnownHostsFile);
        try
        {
            using var pinned = await PinnedServer.ConnectAsync(server, knownHosts, prompt, cancellationToken);

            // Prove the pin works: a normal request over a connection that accepts only the proven certificate.
            var health = await pinned.Http.GetFromJsonAsync("health", ContractsJsonContext.Default.HealthResponse, cancellationToken);
            if (health?.TlsCertSha256 != pinned.Pin.CertSha256)
            {
                await stderr.WriteLineAsync("the server's /health reports a different certificate than the one pinned");
                return 1;
            }

            await stdout.WriteLineAsync($"Connected to {pinned.Pin.Authority}");
            await stdout.WriteLineAsync($"Host key: {pinned.Pin.HostKey.Fingerprint} ({KeyLabel(pinned.Pin.HostKey)})");
            await stdout.WriteLineAsync($"TLS certificate pinned: SHA256:{pinned.Pin.CertSha256}");
            return 0;
        }
        catch (HostKeyMismatchException ex)
        {
            await WriteMismatchAsync(stderr, ex);
            return 1;
        }
        catch (HostVerificationException ex)
        {
            await stderr.WriteLineAsync($"Host key verification failed: {ex.Message}");
            return 1;
        }
        catch (HostUnreachableException ex)
        {
            await stderr.WriteLineAsync(ex.Message);
            return 2;
        }
        catch (HttpRequestException ex)
        {
            await stderr.WriteLineAsync($"request to {server} failed: {ex.Message}");
            return 2;
        }
    }

    private static string KeyLabel(SshPublicKey key) => key.KeyType == SshKeyTypes.Ed25519 ? "ED25519" : key.KeyType;

    /// <summary>The same wording as OpenSSH, so it's recognised for what it is.</summary>
    private static async Task WriteMismatchAsync(TextWriter stderr, HostKeyMismatchException ex)
    {
        const string Bar = "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@";
        await stderr.WriteLineAsync(Bar);
        await stderr.WriteLineAsync("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @");
        await stderr.WriteLineAsync(Bar);
        await stderr.WriteLineAsync("IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!");
        await stderr.WriteLineAsync("Someone could be eavesdropping on you right now (man-in-the-middle attack)!");
        await stderr.WriteLineAsync("It is also possible that the host key has just been changed.");
        await stderr.WriteLineAsync($"The {KeyLabel(ex.Presented)} key sent by {ex.Authority} has fingerprint {ex.Presented.Fingerprint}.");
        foreach (var known in ex.Known)
        {
            await stderr.WriteLineAsync($"Known key: {known.Key.Fingerprint} ({KeyLabel(known.Key)}) in {ex.KnownHostsPath}:{known.LineNumber}");
        }

        await stderr.WriteLineAsync($"Remove that line from {ex.KnownHostsPath} only if you know why the key changed.");
        await stderr.WriteLineAsync("Host key verification failed.");
    }

    internal sealed class AcceptNewPrompt(TextWriter stderr) : IHostKeyPrompt
    {
        public async Task<bool> ConfirmNewHostAsync(string authority, SshPublicKey hostKey, CancellationToken cancellationToken)
        {
            await stderr.WriteLineAsync($"Warning: Permanently added '{authority}' ({KeyLabel(hostKey)}) to the list of known hosts.");
            return true;
        }
    }

    internal sealed class ConsolePrompt(TextReader stdin, TextWriter stderr) : IHostKeyPrompt
    {
        public async Task<bool> ConfirmNewHostAsync(string authority, SshPublicKey hostKey, CancellationToken cancellationToken)
        {
            await stderr.WriteLineAsync($"The authenticity of host '{authority}' can't be established.");
            await stderr.WriteLineAsync($"{KeyLabel(hostKey)} key fingerprint is {hostKey.Fingerprint}.");
            while (true)
            {
                await stderr.WriteAsync("Are you sure you want to continue connecting (yes/no)? ");
                var answer = (await stdin.ReadLineAsync(cancellationToken))?.Trim();
                switch (answer?.ToUpperInvariant())
                {
                    case "YES":
                        await stderr.WriteLineAsync($"Warning: Permanently added '{authority}' ({KeyLabel(hostKey)}) to the list of known hosts.");
                        return true;
                    case "NO" or null:
                        return false;
                    default:
                        await stderr.WriteLineAsync("Please type 'yes' or 'no'.");
                        break;
                }
            }
        }
    }

    internal sealed class NoTerminalPrompt(TextWriter stderr) : IHostKeyPrompt
    {
        public async Task<bool> ConfirmNewHostAsync(string authority, SshPublicKey hostKey, CancellationToken cancellationToken)
        {
            await stderr.WriteLineAsync($"{authority} is not a known host ({KeyLabel(hostKey)} {hostKey.Fingerprint}) and there is no terminal to ask; use --accept-new to add it.");
            return false;
        }
    }
}
