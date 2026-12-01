using System.CommandLine;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SshAuth.Agent;
using SshAuth.Client.Accounts;
using SshAuth.Client.Trust;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>register</c>, <c>login</c>, <c>logout</c>, <c>whoami</c> (roadmap 4.7) and <c>account keys</c>
/// (roadmap 5.7). Each one proves the host first, and only then reads a password or sends anything.
/// Authenticated commands pick a method as ssh does (architecture D13): agent keys, then the password
/// session. Exit codes: 0 success, 1 refused (host verification, credentials, validation, an expired
/// session), 2 the server couldn't be reached or the arguments are wrong.
/// </summary>
internal static class AccountCommands
{
    /// <param name="Agent">Signing keys; null means none (tests). The CLI passes the ssh-agent.</param>
    internal sealed record Io(IHostKeyPrompt HostPrompt, IPasswordReader Passwords, TextWriter Stdout, TextWriter Stderr, IKeySource? Agent = null)
    {
        public IKeySource Keys => Agent ?? NoKeys.Instance;
    }

    public static IEnumerable<Command> Create()
    {
        yield return WithUsername("register", "Create an account with a password", RegisterAsync);
        yield return WithUsername("login", "Log in with a password and keep the session in sessions.json", LoginAsync);
        yield return WhoAmI();
        yield return Logout();
        yield return Account();
    }

    private static Command WithUsername(string name, string description, Func<ServerTarget, string, string, Io, CancellationToken, Task<int>> run)
    {
        var args = new ServerArgs();
        var username = new Argument<string>("username");
        var passwordStdin = new Option<bool>("--password-stdin") { Description = "Read the password from the first line of stdin" };
        var command = new Command(name, description) { username, passwordStdin };
        args.AddTo(command);
        command.SetAction((parse, ct) =>
        {
            var target = args.Read(parse);
            var passwords = parse.GetValue(passwordStdin) ? new StdinPasswordReader(Console.In, Console.Error) : HiddenPasswordReader.ForConsole(Console.Error);
            // With --password-stdin, stdin holds the password, so an unknown host can't be confirmed interactively.
            var prompt = parse.GetValue(passwordStdin) && !target.AcceptNew ? new ServerArgs.NoTerminalPrompt(Console.Error) : ServerArgs.ConsolePromptFor(target);
            return run(target, parse.GetValue(username)!, ClientPaths.ForCurrentUser().SessionsFile, new Io(prompt, passwords, Console.Out, Console.Error), ct);
        });
        return command;
    }

    /// <summary>The console <see cref="Io"/> for commands that don't read passwords.</summary>
    internal static Io ConsoleIo(ServerTarget target) =>
        new(ServerArgs.ConsolePromptFor(target), new NoTerminalPasswordReader(Console.Error), Console.Out, Console.Error, AgentKeySource.FromEnvironment());

    private static Command WhoAmI()
    {
        var args = new ServerArgs();
        var auth = new AuthArgs();
        var command = new Command("whoami", "Show the account and method this client authenticates with");
        args.AddTo(command);
        auth.AddTo(command);
        command.SetAction((parse, ct) =>
        {
            var target = args.Read(parse);
            return WhoAmIAsync(target, auth.Read(parse), ClientPaths.ForCurrentUser().SessionsFile, ConsoleIo(target), TimeProvider.System, ct);
        });
        return command;
    }

    private static Command Logout()
    {
        var server = new Option<string>("--server") { Description = "Server URL", DefaultValueFactory = _ => ServerArgs.DefaultServer };
        var command = new Command("logout", "Forget the password session for a server") { server };
        command.SetAction(parse => LogoutAsync(parse.GetValue(server)!, ClientPaths.ForCurrentUser().SessionsFile, Console.Out, Console.Error));
        return command;
    }

    private static Command Account()
    {
        var keys = new Command("keys", "The SSH keys on your account") { KeysAdd(), KeysList(), KeysRemove() };
        return new Command("account", "Manage your account") { keys };
    }

    private static Command KeysAdd()
    {
        var args = new ServerArgs();
        var auth = new AuthArgs(withKey: false); // --key names the key to add here
        var key = new Option<string?>("--key") { Description = "The agent key to add, by fingerprint (SHA256:…); needed when the agent holds more than one" };
        var comment = new Option<string?>("--comment") { Description = "A label for the key (default: the agent's comment)" };
        var command = new Command("add", "Add an agent key to your account; the agent signs a proof that you hold it") { key, comment };
        args.AddTo(command);
        auth.AddTo(command);
        command.SetAction((parse, ct) =>
        {
            var target = args.Read(parse);
            return AddKeyAsync(target, auth.Read(parse), parse.GetValue(key), parse.GetValue(comment), ClientPaths.ForCurrentUser().SessionsFile, ConsoleIo(target), TimeProvider.System, ct);
        });
        return command;
    }

    private static Command KeysList()
    {
        var args = new ServerArgs();
        var auth = new AuthArgs();
        var command = new Command("list", "List the SSH keys on your account");
        args.AddTo(command);
        auth.AddTo(command);
        command.SetAction((parse, ct) =>
        {
            var target = args.Read(parse);
            return ListKeysAsync(target, auth.Read(parse), ClientPaths.ForCurrentUser().SessionsFile, ConsoleIo(target), TimeProvider.System, ct);
        });
        return command;
    }

    private static Command KeysRemove()
    {
        var args = new ServerArgs();
        var auth = new AuthArgs();
        var fingerprint = new Argument<string>("fingerprint") { Description = "SHA256:… as shown by: sshpoc account keys list" };
        var command = new Command("remove", "Remove an SSH key from your account") { fingerprint };
        args.AddTo(command);
        auth.AddTo(command);
        command.SetAction((parse, ct) =>
        {
            var target = args.Read(parse);
            return RemoveKeyAsync(target, auth.Read(parse), parse.GetValue(fingerprint)!, ClientPaths.ForCurrentUser().SessionsFile, ConsoleIo(target), TimeProvider.System, ct);
        });
        return command;
    }

    internal static Task<int> RegisterAsync(ServerTarget target, string username, string sessionsFile, Io io, CancellationToken cancellationToken) =>
        ServerArgs.RunPinnedAsync(target, io.HostPrompt, io.Stderr, async pinned =>
        {
            var password = await io.Passwords.ReadAsync($"New password for {username}@{pinned.Pin.Authority}: ", cancellationToken);
            if (password is null)
            {
                return 1;
            }

            if (io.Passwords.Interactive && await io.Passwords.ReadAsync("Retype the password: ", cancellationToken) != password)
            {
                await io.Stderr.WriteLineAsync("The passwords don't match.");
                return 1;
            }

            using var response = await pinned.Http.PostAsJsonAsync("auth/register", new RegisterRequest(username, password), ContractsJsonContext.Default.RegisterRequest, cancellationToken);
            if (response.StatusCode != HttpStatusCode.Created)
            {
                return await RefusedAsync(response, io.Stderr, cancellationToken);
            }

            var created = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.RegisterResponse, cancellationToken);
            await io.Stdout.WriteLineAsync($"Registered {created!.Username} on {pinned.Pin.Authority}. Log in with: sshpoc login {created.Username}");
            return 0;
        }, cancellationToken);

    internal static Task<int> LoginAsync(ServerTarget target, string username, string sessionsFile, Io io, CancellationToken cancellationToken) =>
        ServerArgs.RunPinnedAsync(target, io.HostPrompt, io.Stderr, async pinned =>
        {
            // ssh order: the host is verified above, before the password is even asked for.
            var password = await io.Passwords.ReadAsync($"{username}@{pinned.Pin.Authority}'s password: ", cancellationToken);
            if (password is null)
            {
                return 1;
            }

            using var response = await pinned.Http.PostAsJsonAsync("auth/login", new LoginRequest(username, password), ContractsJsonContext.Default.LoginRequest, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return await RefusedAsync(response, io.Stderr, cancellationToken);
            }

            var tokens = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.AccessTokenResponse, cancellationToken);
            var stored = UsernameOf(username);
            var previous = new SessionStore(sessionsFile).Get(pinned.Pin.Authority);
            new SessionStore(sessionsFile).Set(pinned.Pin.Authority, new SessionEntry(stored, tokens!.RefreshToken, previous?.LastWorkingKey));
            await io.Stdout.WriteLineAsync($"Logged in as {stored} on {pinned.Pin.Authority}");
            return 0;
        }, cancellationToken);

    internal static Task<int> WhoAmIAsync(ServerTarget target, AuthOptions auth, string sessionsFile, Io io, TimeProvider time, CancellationToken cancellationToken) =>
        RunAuthenticatedAsync(target, auth, sessionsFile, io, time, async (_, client) =>
        {
            using var response = await client.Http.GetAsync("whoami", cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return await RefusedAsync(response, io.Stderr, cancellationToken);
            }

            var me = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.WhoAmIResponse, cancellationToken);
            await io.Stdout.WriteLineAsync(me!.Fingerprint is null ? $"{me.Username} ({me.Method})" : $"{me.Username} ({me.Method} {me.Fingerprint})");
            return 0;
        }, cancellationToken);

    /// <summary>
    /// <c>account keys add</c>: signs the §8 proof of possession with the new key, through the agent, for
    /// this account, server and certificate. The request itself is authenticated like any other.
    /// </summary>
    internal static Task<int> AddKeyAsync(ServerTarget target, AuthOptions auth, string? keyFingerprint, string? comment, string sessionsFile, Io io, TimeProvider time, CancellationToken cancellationToken) =>
        RunAuthenticatedAsync(target, auth, sessionsFile, io, time, async (pinned, client) =>
        {
            IReadOnlyList<AgentKey> agentKeys;
            try
            {
                // Listed again even if authentication didn't need the agent (--auth password).
                agentKeys = client.AgentKeys.Count > 0 ? client.AgentKeys : await io.Keys.ListAsync(cancellationToken);
            }
            catch (AgentException ex)
            {
                await io.Stderr.WriteLineAsync($"Can't add a key without ssh-agent: {ex.Message}");
                return 2;
            }

            AgentKey? key;
            if (keyFingerprint is not null)
            {
                key = agentKeys.FirstOrDefault(k => k.PublicKey.Fingerprint == keyFingerprint);
                if (key is null)
                {
                    await io.Stderr.WriteLineAsync($"The agent has no key {keyFingerprint}. Add it with ssh-add; see: sshpoc keys");
                    return 2;
                }
            }
            else if (agentKeys.Count == 1)
            {
                key = agentKeys[0];
            }
            else
            {
                await io.Stderr.WriteLineAsync(agentKeys.Count == 0
                    ? "The agent has no usable keys. Add one with ssh-add."
                    : "The agent holds more than one key; choose one with --key:");
                foreach (var k in agentKeys)
                {
                    await io.Stderr.WriteLineAsync($"  {k.PublicKey.Fingerprint} {k.Comment} ({KeysCommand.DisplayType(k.PublicKey.KeyType)})");
                }

                return 2;
            }

            var account = await GetAccountAsync(client, io.Stderr, cancellationToken);
            if (account is null)
            {
                return 1;
            }

            var fingerprint = key.PublicKey.Fingerprint;
            if (account.Keys.Any(k => k.Fingerprint == fingerprint))
            {
                await io.Stdout.WriteLineAsync($"{fingerprint} is already on {account.Username}'s account on {pinned.Pin.Authority}.");
                return 0;
            }

            var publicKey = key.PublicKey.ToText();
            var ts = time.GetUtcNow().ToUnixTimeSeconds();
            var nonce = SignedRequest.NewNonce();
            var message = KeyEnrollment.BuildMessage(pinned.Pin.Authority, account.Id, publicKey, ts, nonce, pinned.Pin.CertSha256);
            SshSigContainer proof;
            try
            {
                proof = await key.Signer.SignSshSigAsync(KeyEnrollment.Namespace, message, cancellationToken: cancellationToken);
            }
            catch (AgentException ex)
            {
                await io.Stderr.WriteLineAsync($"The agent didn't sign the proof with {fingerprint}: {ex.Message}");
                return 1;
            }

            var label = (comment ?? key.Comment).Trim();
            var request = new AddKeyRequest(publicKey, label, ts, nonce, Convert.ToBase64String(proof.ToBlob()));
            using var response = await client.Http.PostAsJsonAsync("account/keys", request, ContractsJsonContext.Default.AddKeyRequest, cancellationToken);
            if (response.StatusCode != HttpStatusCode.Created)
            {
                return await RefusedAsync(response, io.Stderr, cancellationToken);
            }

            await io.Stdout.WriteLineAsync($"Added {fingerprint} ({KeysCommand.DisplayType(key.PublicKey.KeyType)}{(label.Length == 0 ? string.Empty : ", " + label)}) to {account.Username} on {pinned.Pin.Authority}.");
            return 0;
        }, cancellationToken);

    internal static Task<int> ListKeysAsync(ServerTarget target, AuthOptions auth, string sessionsFile, Io io, TimeProvider time, CancellationToken cancellationToken) =>
        RunAuthenticatedAsync(target, auth, sessionsFile, io, time, async (pinned, client) =>
        {
            var account = await GetAccountAsync(client, io.Stderr, cancellationToken);
            if (account is null)
            {
                return 1;
            }

            if (account.Keys.Count == 0)
            {
                await io.Stdout.WriteLineAsync($"No SSH keys on {account.Username}'s account on {pinned.Pin.Authority}. Add one with: sshpoc account keys add");
                return 0;
            }

            await io.Stdout.WriteLineAsync($"SSH keys on {account.Username}'s account on {pinned.Pin.Authority}:");
            foreach (var key in account.Keys)
            {
                var used = key.LastUsedAt is { } at ? Timestamp(at) : "never";
                await io.Stdout.WriteLineAsync($"{key.Fingerprint} {(key.Comment.Length == 0 ? "(no comment)" : key.Comment)} ({KeysCommand.DisplayType(key.KeyType)}) added {Timestamp(key.CreatedAt)}, last used {used}");
            }

            return 0;
        }, cancellationToken);

    internal static Task<int> RemoveKeyAsync(ServerTarget target, AuthOptions auth, string fingerprint, string sessionsFile, Io io, TimeProvider time, CancellationToken cancellationToken) =>
        RunAuthenticatedAsync(target, auth, sessionsFile, io, time, async (pinned, client) =>
        {
            using var response = await client.Http.DeleteAsync("account/keys/" + Uri.EscapeDataString(fingerprint), cancellationToken);
            if (response.StatusCode != HttpStatusCode.NoContent)
            {
                return await RefusedAsync(response, io.Stderr, cancellationToken);
            }

            // Don't lead with a key that can no longer work.
            var store = new SessionStore(sessionsFile);
            if (store.Get(pinned.Pin.Authority) is { } entry && entry.LastWorkingKey == fingerprint)
            {
                store.Set(pinned.Pin.Authority, entry with { LastWorkingKey = null });
            }

            await io.Stdout.WriteLineAsync($"Removed {fingerprint} from your account on {pinned.Pin.Authority}.");
            return 0;
        }, cancellationToken);

    /// <summary>The fingerprints on the account this client authenticates as, for <c>sshpoc keys --server</c>.</summary>
    internal static Task<int> AnnotateAgentKeysAsync(ServerTarget target, AuthOptions auth, string sessionsFile, Io io, TimeProvider time, CancellationToken cancellationToken) =>
        RunAuthenticatedAsync(target, auth, sessionsFile, io, time, async (pinned, client) =>
        {
            IReadOnlyList<AgentKey> agentKeys;
            try
            {
                agentKeys = await io.Keys.ListAsync(cancellationToken);
            }
            catch (AgentException ex)
            {
                await io.Stderr.WriteLineAsync(ex.Message);
                return 2;
            }

            var account = await GetAccountAsync(client, io.Stderr, cancellationToken);
            if (account is null)
            {
                return 1;
            }

            var onAccount = account.Keys.Select(k => k.Fingerprint).ToHashSet(StringComparer.Ordinal);
            foreach (var key in agentKeys)
            {
                var comment = string.IsNullOrEmpty(key.Comment) ? "(no comment)" : key.Comment;
                var mark = onAccount.Contains(key.PublicKey.Fingerprint) ? $" [on {account.Username}@{pinned.Pin.Authority}]" : string.Empty;
                await io.Stdout.WriteLineAsync($"{key.PublicKey.KeySizeBits} {key.PublicKey.Fingerprint} {comment} ({KeysCommand.DisplayType(key.PublicKey.KeyType)}){mark}");
            }

            return 0;
        }, cancellationToken);

    /// <summary>Forgets the password session locally; needs no connection. The refresh token stops working when it expires.</summary>
    internal static async Task<int> LogoutAsync(string server, string sessionsFile, TextWriter stdout, TextWriter stderr)
    {
        if (!ServerArgs.TryParseServer(server, out var uri))
        {
            await stderr.WriteLineAsync($"--server must be an https:// URL, got '{server}'");
            return 2;
        }

        var authority = Authority.FromUri(uri);
        var removed = new SessionStore(sessionsFile).RemovePasswordSession(authority);
        await stdout.WriteLineAsync(removed ? $"Logged out of {authority}" : $"Not logged in to {authority}");
        return 0;
    }

    /// <summary>Proves the host, picks the credentials (D13), and runs <paramref name="body"/> with them.</summary>
    private static Task<int> RunAuthenticatedAsync(ServerTarget target, AuthOptions auth, string sessionsFile, Io io, TimeProvider time, Func<PinnedServer, ClientAuth, Task<int>> body, CancellationToken cancellationToken) =>
        ServerArgs.RunPinnedAsync(target, io.HostPrompt, io.Stderr, async pinned =>
        {
            try
            {
                using var client = await ClientAuth.CreateAsync(pinned, auth, io.Keys, new SessionStore(sessionsFile), time, cancellationToken);
                return await body(pinned, client);
            }
            catch (Exception ex) when (ex is NotAuthenticatedException or SessionExpiredException)
            {
                await io.Stderr.WriteLineAsync(ex.Message);
                return 1;
            }
        }, cancellationToken);

    private static async Task<AccountResponse?> GetAccountAsync(ClientAuth client, TextWriter stderr, CancellationToken cancellationToken)
    {
        using var response = await client.Http.GetAsync("account", cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            await RefusedAsync(response, stderr, cancellationToken);
            return null;
        }

        return await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.AccountResponse, cancellationToken);
    }

    private static string Timestamp(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    /// <summary>The server stores names lowercase (architecture D10).</summary>
    private static string UsernameOf(string typed) => typed.Trim().ToLowerInvariant();

    /// <summary>Prints the server's problem details. A refusal is exit 1; anything unexpected is 2.</summary>
    private static async Task<int> RefusedAsync(HttpResponseMessage response, TextWriter stderr, CancellationToken cancellationToken)
    {
        ProblemResponse? problem = null;
        try
        {
            problem = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.ProblemResponse, cancellationToken);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
        {
        }

        var status = (int)response.StatusCode;
        await stderr.WriteLineAsync(problem is null
            ? $"The server refused the request ({status} {response.ReasonPhrase})."
            : $"{problem.Title}{(problem.Detail is null ? string.Empty : ": " + problem.Detail)} ({status})");
        foreach (var error in problem?.Errors?.Values.SelectMany(e => e) ?? [])
        {
            await stderr.WriteLineAsync($"  {error}");
        }

        return status is >= 400 and < 500 ? 1 : 2;
    }

    private sealed class NoKeys : IKeySource
    {
        public static readonly NoKeys Instance = new();

        public Task<IReadOnlyList<AgentKey>> ListAsync(CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<AgentKey>>([]);
    }
}

/// <summary><c>--auth</c> and <c>--key</c> (architecture D13).</summary>
internal sealed class AuthArgs(bool withKey = true)
{
    public Option<AuthMethod> Method { get; } = new("--auth") { Description = "auto (agent keys, then the password session), key, or password", DefaultValueFactory = _ => AuthMethod.Auto };

    public Option<string?> Key { get; } = new("--key") { Description = "Sign only with this agent key (SHA256:…)" };

    public void AddTo(Command command)
    {
        command.Options.Add(Method);
        if (withKey)
        {
            command.Options.Add(Key);
        }
    }

    public AuthOptions Read(ParseResult parse) => new(parse.GetValue(Method), withKey ? parse.GetValue(Key) : null);
}
