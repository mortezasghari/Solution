using System.CommandLine;
using SshAuth.Agent;
using SshAuth.Client.Trust;
using SshAuth.Core.Ssh;

namespace SshAuth.Client.Commands;

/// <summary>Which server a command talks to and how its host key is checked.</summary>
internal sealed record ServerTarget(string Server, string KnownHostsFile, bool AcceptNew);

/// <summary>
/// The <c>--server</c>, <c>--known-hosts</c> and <c>--accept-new</c> options every networked command
/// shares, and running a command body over a server whose host key was proven (phase 3). Every command
/// that sends anything beyond the host-proof challenge goes through <see cref="RunPinnedAsync"/>, so a
/// password or token never reaches a server that hasn't proven its host key.
/// </summary>
internal sealed class ServerArgs
{
    public const string DefaultServer = "https://localhost:5001";

    /// <param name="serverOptional">For commands that work without a server: <c>--server</c> then has no default.</param>
    public ServerArgs(bool serverOptional = false)
    {
        Server = serverOptional
            ? new Option<string>("--server") { Description = "Server URL" }
            : new Option<string>("--server") { Description = "Server URL", DefaultValueFactory = _ => DefaultServer };
    }

    public Option<string> Server { get; }

    public Option<string?> KnownHosts { get; } = new("--known-hosts") { Description = "known_hosts file (default: <config dir>/known_hosts)" };

    public Option<bool> AcceptNew { get; } = new("--accept-new") { Description = "Add unknown hosts without asking (like StrictHostKeyChecking=accept-new); a changed key is still refused" };

    public void AddTo(Command command)
    {
        command.Options.Add(Server);
        command.Options.Add(KnownHosts);
        command.Options.Add(AcceptNew);
    }

    public ServerTarget Read(ParseResult parse) => new(
        parse.GetValue(Server)!,
        parse.GetValue(KnownHosts) ?? ClientPaths.ForCurrentUser().KnownHostsFile,
        parse.GetValue(AcceptNew));

    /// <summary>The target, or null when <c>--server</c> wasn't given (only with <c>serverOptional</c>).</summary>
    public ServerTarget? ReadOptional(ParseResult parse) => parse.GetValue(Server) is null ? null : Read(parse);

    /// <summary>How an unknown host is handled: <c>--accept-new</c>, an interactive question, or a refusal without a terminal.</summary>
    public static IHostKeyPrompt ConsolePromptFor(ServerTarget target) =>
        target.AcceptNew ? new AcceptNewPrompt(Console.Error)
        : !Console.IsInputRedirected ? new ConsolePrompt(Console.In, Console.Error)
        : new NoTerminalPrompt(Console.Error);

    /// <summary>
    /// Proves the host, then runs <paramref name="body"/> over the pinned connection.
    /// Exit codes: the body's own, 1 when host verification fails, 2 when the server can't be reached.
    /// </summary>
    public static async Task<int> RunPinnedAsync(ServerTarget target, IHostKeyPrompt prompt, TextWriter stderr, Func<PinnedServer, Task<int>> body, CancellationToken cancellationToken)
    {
        if (!TryParseServer(target.Server, out var server))
        {
            await stderr.WriteLineAsync($"--server must be an https:// URL, got '{target.Server}'");
            return 2;
        }

        var knownHosts = new KnownHostsStore(target.KnownHostsFile);
        try
        {
            using var pinned = await PinnedServer.ConnectAsync(server, knownHosts, prompt, cancellationToken);
            return await body(pinned);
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

    public static bool TryParseServer(string value, out Uri server) =>
        Uri.TryCreate(value, UriKind.Absolute, out server!) && server.Scheme == Uri.UriSchemeHttps;

    public static string KeyLabel(SshPublicKey key) => key.KeyType == SshKeyTypes.Ed25519 ? "ED25519" : key.KeyType;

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
