using System.CommandLine;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SshAuth.Agent;
using SshAuth.Client.Accounts;
using SshAuth.Client.Trust;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>register</c>, <c>login</c>, <c>logout</c> and <c>whoami</c> (roadmap 4.7). Each one proves the
/// host first, and only then reads a password or sends anything. Exit codes: 0 success, 1 refused
/// (host verification, credentials, validation, an expired session), 2 the server couldn't be reached
/// or the arguments are wrong.
/// </summary>
internal static class AccountCommands
{
    internal sealed record Io(IHostKeyPrompt HostPrompt, IPasswordReader Passwords, TextWriter Stdout, TextWriter Stderr);

    public static IEnumerable<Command> Create()
    {
        yield return WithUsername("register", "Create an account with a password", RegisterAsync);
        yield return WithUsername("login", "Log in with a password and keep the session in sessions.json", LoginAsync);
        yield return Plain("whoami", "Show the account and method this client authenticates with", (target, sessions, io, ct) => WhoAmIAsync(target, sessions, io, TimeProvider.System, ct));
        yield return Logout();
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

    private static Command Plain(string name, string description, Func<ServerTarget, string, Io, CancellationToken, Task<int>> run)
    {
        var args = new ServerArgs();
        var command = new Command(name, description);
        args.AddTo(command);
        command.SetAction((parse, ct) =>
        {
            var target = args.Read(parse);
            var io = new Io(ServerArgs.ConsolePromptFor(target), new NoTerminalPasswordReader(Console.Error), Console.Out, Console.Error);
            return run(target, ClientPaths.ForCurrentUser().SessionsFile, io, ct);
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

    internal static Task<int> WhoAmIAsync(ServerTarget target, string sessionsFile, Io io, TimeProvider time, CancellationToken cancellationToken) =>
        ServerArgs.RunPinnedAsync(target, io.HostPrompt, io.Stderr, async pinned =>
        {
            var store = new SessionStore(sessionsFile);
            var entry = store.Get(pinned.Pin.Authority);
            if (entry is null)
            {
                await io.Stderr.WriteLineAsync($"Not logged in to {pinned.Pin.Authority}. Log in with: sshpoc login <username>");
                return 1;
            }

            using var session = new PasswordSession(pinned.Http, store, pinned.Pin.Authority, entry, time);
            using var http = pinned.CreateClient(new BearerHandler(session));
            try
            {
                using var response = await http.GetAsync("whoami", cancellationToken);
                if (response.StatusCode != HttpStatusCode.OK)
                {
                    return await RefusedAsync(response, io.Stderr, cancellationToken);
                }

                var me = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.WhoAmIResponse, cancellationToken);
                await io.Stdout.WriteLineAsync(me!.Fingerprint is null ? $"{me.Username} ({me.Method})" : $"{me.Username} ({me.Method} {me.Fingerprint})");
                return 0;
            }
            catch (SessionExpiredException ex)
            {
                await io.Stderr.WriteLineAsync(ex.Message);
                return 1;
            }
        }, cancellationToken);

    /// <summary>Forgets the session locally; needs no connection. The refresh token stops working when it expires.</summary>
    internal static async Task<int> LogoutAsync(string server, string sessionsFile, TextWriter stdout, TextWriter stderr)
    {
        if (!ServerArgs.TryParseServer(server, out var uri))
        {
            await stderr.WriteLineAsync($"--server must be an https:// URL, got '{server}'");
            return 2;
        }

        var authority = Authority.FromUri(uri);
        var removed = new SessionStore(sessionsFile).Remove(authority);
        await stdout.WriteLineAsync(removed ? $"Logged out of {authority}" : $"Not logged in to {authority}");
        return 0;
    }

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
}
