using System.Net;
using SshAuth.Client.Accounts;
using SshAuth.Client.Commands;
using SshAuth.Client.Trust;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 4.7: <c>sshpoc register</c>, <c>login</c>, <c>logout</c> and <c>whoami</c> against the real server.</summary>
[Trait("Roadmap", "4.7")]
public sealed class AccountCommandTests : IAsyncLifetime
{
    private const string Password = AccountApi.Password;
    private readonly TempConfig _config = new();
    private TestHost? _host;

    private TestHost Host => _host!;

    private string Sessions => _config.File(Path.Combine("client", "sessions.json"));

    private ServerTarget Target => new(Host.BaseAddress.ToString(), _config.File("known_hosts"), AcceptNew: true);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync() => _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey());

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync();
        _config.Dispose();
    }

    private sealed record Result(int Exit, string Out, string Err);

    private static async Task<Result> RunAsync(Func<AccountCommands.Io, Task<int>> command, IPasswordReader? passwords = null, IHostKeyPrompt? prompt = null)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var io = new AccountCommands.Io(prompt ?? new RecordingPrompt(true), passwords ?? new FixedPasswords(false), stdout, stderr);
        var exit = await command(io);
        return new Result(exit, stdout.ToString(), stderr.ToString());
    }

    private Task<Result> RegisterAsync(string username, params string[] passwords) =>
        RunAsync(io => AccountCommands.RegisterAsync(Target, username, Sessions, io, Ct), new FixedPasswords(false, passwords));

    private Task<Result> LoginAsync(string username, string password) =>
        RunAsync(io => AccountCommands.LoginAsync(Target, username, Sessions, io, Ct), new FixedPasswords(false, password));

    private Task<Result> WhoAmIAsync() =>
        RunAsync(io => AccountCommands.WhoAmIAsync(Target, AuthOptions.Default, Sessions, io, TimeProvider.System, Ct));

    private async Task<Result> LogoutAsync(string? server = null)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await AccountCommands.LogoutAsync(server ?? Host.BaseAddress.ToString(), Sessions, stdout, stderr);
        return new Result(exit, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public async Task Register_login_whoami_logout()
    {
        var register = await RegisterAsync("Alice", Password);
        Assert.True(register.Exit == 0, register.Err);
        Assert.Contains($"Registered alice on 127.0.0.1:{Host.Port}", register.Out, StringComparison.Ordinal);
        Assert.False(File.Exists(Sessions)); // registering doesn't log in

        var login = await LoginAsync("alice", Password);
        Assert.True(login.Exit == 0, login.Err);
        Assert.Equal($"Logged in as alice on 127.0.0.1:{Host.Port}", login.Out.Trim());
        Assert.Equal("alice", new SessionStore(Sessions).Get($"127.0.0.1:{Host.Port}")!.Username);

        var whoami = await WhoAmIAsync();
        Assert.True(whoami.Exit == 0, whoami.Err);
        Assert.Equal("alice (pwd)", whoami.Out.Trim());

        // A second run uses the refresh token the first one saved.
        Assert.Equal("alice (pwd)", (await WhoAmIAsync()).Out.Trim());

        var logout = await LogoutAsync();
        Assert.Equal(0, logout.Exit);
        Assert.Equal($"Logged out of 127.0.0.1:{Host.Port}", logout.Out.Trim());
        Assert.Null(new SessionStore(Sessions).Get($"127.0.0.1:{Host.Port}"));

        var after = await WhoAmIAsync();
        Assert.Equal(1, after.Exit);
        Assert.Contains("Not logged in", after.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Logging_in_with_a_different_case_stores_the_canonical_name()
    {
        Assert.Equal(0, (await RegisterAsync("alice", Password)).Exit);

        Assert.Equal(0, (await LoginAsync("ALICE", Password)).Exit);

        Assert.Equal("alice (pwd)", (await WhoAmIAsync()).Out.Trim());
    }

    [Fact]
    public async Task A_taken_name_is_exit_1()
    {
        Assert.Equal(0, (await RegisterAsync("alice", Password)).Exit);

        var again = await RegisterAsync("alice", "another password");

        Assert.Equal(1, again.Exit);
        Assert.Contains("Username is taken", again.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_short_password_is_exit_1_with_identitys_message()
    {
        var result = await RegisterAsync("alice", "short");

        Assert.Equal(1, result.Exit);
        Assert.Contains("Passwords must be at least 12 characters.", result.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_interactive_register_asks_twice_and_a_mismatch_registers_nothing()
    {
        var mismatch = await RunAsync(io => AccountCommands.RegisterAsync(Target, "alice", Sessions, io, Ct), new FixedPasswords(true, Password, Password + "x"));
        Assert.Equal(1, mismatch.Exit);
        Assert.Contains("don't match", mismatch.Err, StringComparison.Ordinal);
        Assert.DoesNotContain("/auth/register", Host.Log.Paths);

        var match = await RunAsync(io => AccountCommands.RegisterAsync(Target, "alice", Sessions, io, Ct), new FixedPasswords(true, Password, Password));
        Assert.Equal(0, match.Exit);
    }

    [Fact]
    public async Task A_wrong_password_is_exit_1_and_stores_nothing()
    {
        Assert.Equal(0, (await RegisterAsync("alice", Password)).Exit);

        var result = await LoginAsync("alice", "not the password");

        Assert.Equal(1, result.Exit);
        Assert.Contains("invalid username or password", result.Err, StringComparison.Ordinal);
        Assert.False(File.Exists(Sessions));
    }

    [Fact]
    public async Task Logging_in_again_replaces_the_session()
    {
        Assert.Equal(0, (await RegisterAsync("alice", Password)).Exit);
        Assert.Equal(0, (await RegisterAsync("bob", Password)).Exit);
        Assert.Equal(0, (await LoginAsync("alice", Password)).Exit);

        Assert.Equal(0, (await LoginAsync("bob", Password)).Exit);

        Assert.Equal("bob (pwd)", (await WhoAmIAsync()).Out.Trim());
    }

    [Fact]
    public async Task A_session_whose_refresh_token_was_spent_elsewhere_asks_to_log_in_again()
    {
        Assert.Equal(0, (await RegisterAsync("alice", Password)).Exit);
        Assert.Equal(0, (await LoginAsync("alice", Password)).Exit);
        var entry = new SessionStore(Sessions).Get($"127.0.0.1:{Host.Port}")!;
        using (var api = new AccountApi(Host.BaseAddress))
        using (var spent = await api.RefreshAsync(entry.RefreshToken!))
        {
            Assert.Equal(HttpStatusCode.OK, spent.StatusCode);
        }

        var whoami = await WhoAmIAsync();

        Assert.Equal(1, whoami.Exit);
        Assert.Contains("sshpoc login alice", whoami.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Logout_without_a_session_still_succeeds()
    {
        var result = await LogoutAsync();

        Assert.Equal(0, result.Exit);
        Assert.Contains("Not logged in", result.Out, StringComparison.Ordinal);
        Assert.Empty(Host.Log.Paths); // logout is local
    }

    [Fact]
    public async Task Sessions_are_kept_per_server()
    {
        Assert.Equal(0, (await RegisterAsync("alice", Password)).Exit);
        Assert.Equal(0, (await LoginAsync("alice", Password)).Exit);
        new SessionStore(Sessions).Set("other.example:443", new SessionEntry("carol", "x"));

        Assert.Equal(0, (await LogoutAsync("https://other.example")).Exit);

        Assert.Equal("alice (pwd)", (await WhoAmIAsync()).Out.Trim());
    }

    [Fact]
    public async Task Registration_disabled_is_exit_1_with_the_servers_reason()
    {
        await Host.DisposeAsync();
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), Host.Port, b => b.Configuration["SshAuth:AllowRegistration"] = "false");

        var result = await RegisterAsync("alice", Password);

        Assert.Equal(1, result.Exit);
        Assert.Contains("Registration is disabled", result.Err, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://127.0.0.1:1")]
    [InlineData("not a url")]
    public async Task A_non_https_server_is_exit_2(string server)
    {
        var target = Target with { Server = server };
        var result = await RunAsync(io => AccountCommands.LoginAsync(target, "alice", Sessions, io, Ct), new FixedPasswords(false, Password));

        Assert.Equal(2, result.Exit);
        Assert.Equal(2, (await LogoutAsync(server)).Exit);
    }

    [Fact]
    public async Task An_unreachable_server_is_exit_2()
    {
        var target = Target with { Server = $"https://127.0.0.1:{TestHost.FreePort()}" };

        var result = await RunAsync(io => AccountCommands.WhoAmIAsync(target, AuthOptions.Default, Sessions, io, TimeProvider.System, Ct));

        Assert.Equal(2, result.Exit);
    }
}
