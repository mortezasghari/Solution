using SshAuth.Client.Accounts;
using SshAuth.Client.Commands;
using SshAuth.KeyFile;

namespace SshAuth.Integration.Tests;

/// <summary>
/// Roadmap 5.7: <c>account keys add|list|remove</c> and <c>keys --server</c> against the real server, with
/// the agent replaced by fixed signers. The phase's "done when": after <c>account keys add</c>,
/// <c>logout</c> and <c>whoami</c> print <c>alice (sshkey SHA256:…)</c>.
/// </summary>
[Trait("Roadmap", "5.7")]
public sealed class KeyCommandTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private readonly FileKeySigner _laptop = TestSigners.Ed25519("laptop");
    private readonly FileKeySigner _desktop = TestSigners.Ed25519("desktop");
    private TestHost? _host;

    private TestHost Host => _host!;

    private string Sessions => _config.File(Path.Combine("client", "sessions.json"));

    private ServerTarget Target => new(Host.BaseAddress.ToString(), _config.File("known_hosts"), AcceptNew: true);

    private string Authority => $"127.0.0.1:{Host.Port}";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey());
        Assert.Equal(0, (await RunAsync(io => AccountCommands.RegisterAsync(Target, "alice", Sessions, io, Ct), passwords: new FixedPasswords(false, AccountApi.Password))).Exit);
    }

    public async ValueTask DisposeAsync()
    {
        _laptop.Dispose();
        _desktop.Dispose();
        await Host.DisposeAsync();
        _config.Dispose();
    }

    private sealed record Result(int Exit, string Out, string Err);

    private static async Task<Result> RunAsync(Func<AccountCommands.Io, Task<int>> command, IKeySource? agent = null, FixedPasswords? passwords = null)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await command(new AccountCommands.Io(new RecordingPrompt(true), passwords ?? new FixedPasswords(false), stdout, stderr, agent));
        return new Result(exit, stdout.ToString(), stderr.ToString());
    }

    private Task<Result> LoginAsync() =>
        RunAsync(io => AccountCommands.LoginAsync(Target, "alice", Sessions, io, Ct), passwords: new FixedPasswords(false, AccountApi.Password));

    private Task<Result> AddAsync(IKeySource agent, string? key = null, string? comment = null, AuthOptions? auth = null) =>
        RunAsync(io => AccountCommands.AddKeyAsync(Target, auth ?? AuthOptions.Default, key, comment, Sessions, io, TimeProvider.System, Ct), agent);

    private Task<Result> ListAsync(IKeySource? agent = null) =>
        RunAsync(io => AccountCommands.ListKeysAsync(Target, AuthOptions.Default, Sessions, io, TimeProvider.System, Ct), agent);

    private Task<Result> RemoveAsync(string fingerprint, IKeySource? agent = null) =>
        RunAsync(io => AccountCommands.RemoveKeyAsync(Target, AuthOptions.Default, fingerprint, Sessions, io, TimeProvider.System, Ct), agent);

    private Task<Result> WhoAmIAsync(IKeySource? agent = null, AuthOptions? auth = null) =>
        RunAsync(io => AccountCommands.WhoAmIAsync(Target, auth ?? AuthOptions.Default, Sessions, io, TimeProvider.System, Ct), agent);

    private async Task<Result> LogoutAsync()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await AccountCommands.LogoutAsync(Host.BaseAddress.ToString(), Sessions, stdout, stderr);
        return new Result(exit, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public async Task Add_a_key_log_out_and_whoami_signs_with_it()
    {
        var agent = new FixedKeys(_laptop);
        Assert.Equal(0, (await LoginAsync()).Exit);
        Assert.Equal("alice (pwd)", (await WhoAmIAsync(agent)).Out.Trim()); // the key isn't on the account yet

        var add = await AddAsync(agent);
        Assert.True(add.Exit == 0, add.Err);
        Assert.Equal($"Added {_laptop.PublicKey.Fingerprint} (ED25519, key-0) to alice on {Authority}.", add.Out.Trim());

        Assert.Equal(0, (await LogoutAsync()).Exit);
        var whoami = await WhoAmIAsync(agent);

        Assert.True(whoami.Exit == 0, whoami.Err);
        Assert.Equal($"alice (sshkey {_laptop.PublicKey.Fingerprint})", whoami.Out.Trim());
        Assert.False(new SessionStore(Sessions).Get(Authority)!.HasPasswordSession);
    }

    [Fact]
    public async Task Add_works_while_signed_in_with_another_key()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);
        Assert.Equal(0, (await AddAsync(new FixedKeys(_laptop))).Exit);
        Assert.Equal(0, (await LogoutAsync()).Exit);

        var add = await AddAsync(new FixedKeys(_laptop, _desktop), key: _desktop.PublicKey.Fingerprint, comment: "office");

        Assert.True(add.Exit == 0, add.Err);
        Assert.Contains("(ED25519, office)", add.Out, StringComparison.Ordinal);
        Assert.Equal($"alice (sshkey {_desktop.PublicKey.Fingerprint})", (await WhoAmIAsync(new FixedKeys(_desktop))).Out.Trim());
    }

    [Fact]
    public async Task Add_with_several_agent_keys_needs_key()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);

        var add = await AddAsync(new FixedKeys(_laptop, _desktop));

        Assert.Equal(2, add.Exit);
        Assert.Contains("choose one with --key", add.Err, StringComparison.Ordinal);
        Assert.Contains(_laptop.PublicKey.Fingerprint, add.Err, StringComparison.Ordinal);
        Assert.Contains(_desktop.PublicKey.Fingerprint, add.Err, StringComparison.Ordinal);
        Assert.DoesNotContain("/account/keys", Host.Log.Paths);
    }

    [Fact]
    public async Task Add_a_key_the_agent_does_not_hold_is_exit_2()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);

        var add = await AddAsync(new FixedKeys(_laptop), key: _desktop.PublicKey.Fingerprint);

        Assert.Equal(2, add.Exit);
        Assert.Contains($"The agent has no key {_desktop.PublicKey.Fingerprint}", add.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Add_with_an_empty_agent_is_exit_2()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);

        var add = await AddAsync(new FixedKeys());

        Assert.Equal(2, add.Exit);
        Assert.Contains("no usable keys", add.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Adding_a_key_that_is_already_there_is_a_no_op()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);
        Assert.Equal(0, (await AddAsync(new FixedKeys(_laptop))).Exit);

        var again = await AddAsync(new FixedKeys(_laptop));

        Assert.Equal(0, again.Exit);
        Assert.Contains("is already on alice's account", again.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_key_on_someone_elses_account_is_refused()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);
        Assert.Equal(0, (await AddAsync(new FixedKeys(_laptop))).Exit);
        Assert.Equal(0, (await RunAsync(io => AccountCommands.RegisterAsync(Target, "bob", Sessions, io, Ct), passwords: new FixedPasswords(false, AccountApi.Password))).Exit);
        Assert.Equal(0, (await RunAsync(io => AccountCommands.LoginAsync(Target, "bob", Sessions, io, Ct), passwords: new FixedPasswords(false, AccountApi.Password))).Exit);

        // Bob's password session, alice's key in the agent: the agent key would sign in as alice, so force the password.
        var add = await AddAsync(new FixedKeys(_laptop), auth: new AuthOptions(AuthMethod.Password));

        Assert.Equal(1, add.Exit);
        Assert.Contains("Key is already in use", add.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_any_way_in_add_says_to_log_in()
    {
        var add = await AddAsync(new FixedKeys(_laptop));

        Assert.Equal(1, add.Exit);
        Assert.Contains("sshpoc login", add.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task List_shows_the_keys_with_comments_and_use()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);
        Assert.Contains("No SSH keys on alice's account", (await ListAsync()).Out, StringComparison.Ordinal);
        Assert.Equal(0, (await AddAsync(new FixedKeys(_laptop), comment: "my laptop")).Exit);

        var before = await ListAsync();
        Assert.Equal(0, before.Exit);
        Assert.Contains($"{_laptop.PublicKey.Fingerprint} my laptop (ED25519) added ", before.Out, StringComparison.Ordinal);
        Assert.Contains("last used never", before.Out, StringComparison.Ordinal);

        var signed = await ListAsync(new FixedKeys(_laptop)); // this request is signed by the key itself
        Assert.Contains("last used 2", signed.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Remove_takes_the_key_off_the_account()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);
        Assert.Equal(0, (await AddAsync(new FixedKeys(_laptop))).Exit);
        Assert.Equal(0, (await WhoAmIAsync(new FixedKeys(_laptop))).Exit); // remembers the laptop key
        Assert.Equal(_laptop.PublicKey.Fingerprint, new SessionStore(Sessions).Get(Authority)!.LastWorkingKey);

        var remove = await RemoveAsync(_laptop.PublicKey.Fingerprint, new FixedKeys(_laptop));

        Assert.True(remove.Exit == 0, remove.Err);
        Assert.Contains($"Removed {_laptop.PublicKey.Fingerprint}", remove.Out, StringComparison.Ordinal);
        Assert.Null(new SessionStore(Sessions).Get(Authority)!.LastWorkingKey);
        Assert.Equal("alice (pwd)", (await WhoAmIAsync(new FixedKeys(_laptop))).Out.Trim());

        Assert.Equal(0, (await LogoutAsync()).Exit);
        var after = await WhoAmIAsync(new FixedKeys(_laptop));
        Assert.Equal(1, after.Exit);
        Assert.Contains("Not logged in", after.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Removing_an_unknown_key_is_exit_1()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);

        var remove = await RemoveAsync(_desktop.PublicKey.Fingerprint);

        Assert.Equal(1, remove.Exit);
        Assert.Contains("No such key on this account", remove.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Keys_with_server_marks_the_ones_on_the_account()
    {
        Assert.Equal(0, (await LoginAsync()).Exit);
        Assert.Equal(0, (await AddAsync(new FixedKeys(_laptop))).Exit);
        var agent = new FixedKeys(_laptop, _desktop);

        var result = await RunAsync(io => AccountCommands.AnnotateAgentKeysAsync(Target, AuthOptions.Default, Sessions, io, TimeProvider.System, Ct), agent);

        Assert.Equal(0, result.Exit);
        var lines = result.Out.Trim().Split('\n').Select(l => l.TrimEnd('\r')).ToArray();
        Assert.Equal($"256 {_laptop.PublicKey.Fingerprint} key-0 (ED25519) [on alice@{Authority}]", lines[0]);
        Assert.Equal($"256 {_desktop.PublicKey.Fingerprint} key-1 (ED25519)", lines[1]);
    }

    [Fact]
    public async Task The_cli_has_the_account_keys_commands_and_auth_options()
    {
        var root = new System.CommandLine.RootCommand();
        foreach (var command in AccountCommands.Create())
        {
            root.Subcommands.Add(command);
        }

        root.Subcommands.Add(KeysCommand.Create());

        Assert.Empty(root.Parse("account keys add --key SHA256:x --comment c --server https://h:1 --auth password").Errors);
        Assert.Empty(root.Parse("account keys list --auth key --key SHA256:x").Errors);
        Assert.Empty(root.Parse("account keys remove SHA256:x").Errors);
        Assert.Empty(root.Parse("whoami --auth auto --key SHA256:x").Errors);
        Assert.Empty(root.Parse("keys --server https://h:1").Errors);
        Assert.NotEmpty(root.Parse("whoami --auth sometimes").Errors);
        Assert.NotEmpty(root.Parse("account keys remove").Errors);
        Assert.NotEmpty(root.Parse("account keys add --key-file x").Errors); // there's no way to hand the client a key file
    }
}
