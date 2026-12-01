using System.Net;
using System.Net.Http.Json;
using SshAuth.Client.Accounts;
using SshAuth.Client.Trust;
using SshAuth.Contracts;
using SshAuth.KeyFile;

namespace SshAuth.Integration.Tests;

/// <summary>
/// Roadmap 5.6: how the client picks a method (architecture D13): <c>--key</c> uses only that key; agent
/// keys are tried in order, moving on after a <c>401</c>; the remembered key goes first; then the password
/// session; <c>--auth</c> forces one method.
/// </summary>
[Trait("Roadmap", "5.6")]
public sealed class ClientAuthTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private readonly FileKeySigner _enrolled = TestSigners.Ed25519("enrolled");
    private readonly FileKeySigner _stranger = TestSigners.Ed25519("stranger");
    private readonly FileKeySigner _stranger2 = TestSigners.Ed25519("stranger2");
    private TestHost? _host;
    private PinnedServer? _pinned;

    private TestHost Host => _host!;

    private PinnedServer Pinned => _pinned!;

    private string Authority => $"127.0.0.1:{Host.Port}";

    private SessionStore Store => new(_config.File("sessions.json"));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey());
        using var api = new AccountApi(Host.BaseAddress);
        var tokens = await api.SignUpAsync("alice");
        using (var account = await api.GetAsync("account", tokens.AccessToken))
        {
            var id = (await AccountApi.ReadAsync(account, ContractsJsonContext.Default.AccountResponse)).Id;
            using var added = await Signed.PostKeyAsync(api.Http, tokens.AccessToken, await Signed.ProofAsync(_enrolled, Authority, id, Host.CertSha256));
            Assert.Equal(HttpStatusCode.Created, added.StatusCode);
        }

        _pinned = await PinnedServer.ConnectAsync(Host.BaseAddress, new KnownHostsStore(_config.File("known_hosts")), new RecordingPrompt(true), Ct);
    }

    public async ValueTask DisposeAsync()
    {
        Pinned.Dispose();
        _enrolled.Dispose();
        _stranger.Dispose();
        _stranger2.Dispose();
        await Host.DisposeAsync();
        _config.Dispose();
    }

    /// <summary>Logs alice in with her password, so sessions.json holds a refresh token.</summary>
    private async Task LoginAsync()
    {
        using var api = new AccountApi(Host.BaseAddress);
        var tokens = await api.LoginOkAsync("alice");
        Store.Set(Authority, (Store.Get(Authority) ?? new SessionEntry()) with { Username = "alice", RefreshToken = tokens.RefreshToken });
    }

    private int WhoAmIRequests => Host.Log.Paths.Count(p => p == "/whoami");

    private async Task<(WhoAmIResponse Me, int Requests)> WhoAmIAsync(AuthOptions options, params SshAuth.Agent.ISshSigner[] agent)
    {
        var before = WhoAmIRequests;
        using var auth = await ClientAuth.CreateAsync(Pinned, options, new FixedKeys(agent), Store, TimeProvider.System, Ct);
        using var response = await auth.Http.GetAsync("whoami", Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var me = (await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.WhoAmIResponse, Ct))!;
        return (me, WhoAmIRequests - before);
    }

    private async Task<NotAuthenticatedException> FailsAsync(AuthOptions options, params SshAuth.Agent.ISshSigner[] agent)
    {
        return await Assert.ThrowsAsync<NotAuthenticatedException>(async () =>
        {
            using var auth = await ClientAuth.CreateAsync(Pinned, options, new FixedKeys(agent), Store, TimeProvider.System, Ct);
            using var response = await auth.Http.GetAsync("whoami", Ct);
        });
    }

    [Fact]
    public async Task An_enrolled_agent_key_authenticates()
    {
        var (me, requests) = await WhoAmIAsync(AuthOptions.Default, _enrolled);

        Assert.Equal(new WhoAmIResponse("alice", "sshkey", _enrolled.PublicKey.Fingerprint), me);
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task Agent_keys_are_tried_in_order_after_a_401()
    {
        var (me, requests) = await WhoAmIAsync(AuthOptions.Default, _stranger, _stranger2, _enrolled);

        Assert.Equal(_enrolled.PublicKey.Fingerprint, me.Fingerprint);
        Assert.Equal(3, requests);
        Assert.Equal(_enrolled.PublicKey.Fingerprint, Store.Get(Authority)!.LastWorkingKey); // remembered for next time
        Assert.False(Store.Get(Authority)!.HasPasswordSession);
    }

    [Fact]
    public async Task The_remembered_key_goes_first()
    {
        Store.Set(Authority, new SessionEntry(LastWorkingKey: _enrolled.PublicKey.Fingerprint));

        var (me, requests) = await WhoAmIAsync(AuthOptions.Default, _stranger, _stranger2, _enrolled);

        Assert.Equal(_enrolled.PublicKey.Fingerprint, me.Fingerprint);
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task A_remembered_key_that_stopped_working_falls_back_to_the_others()
    {
        Store.Set(Authority, new SessionEntry(LastWorkingKey: _stranger.PublicKey.Fingerprint));

        var (me, requests) = await WhoAmIAsync(AuthOptions.Default, _enrolled, _stranger);

        Assert.Equal(_enrolled.PublicKey.Fingerprint, me.Fingerprint);
        Assert.Equal(2, requests);
        Assert.Equal(_enrolled.PublicKey.Fingerprint, Store.Get(Authority)!.LastWorkingKey);
    }

    [Fact]
    public async Task Within_one_run_the_working_key_is_reused_without_retrying_the_others()
    {
        var before = WhoAmIRequests;
        using var auth = await ClientAuth.CreateAsync(Pinned, AuthOptions.Default, new FixedKeys(_stranger, _enrolled), Store, TimeProvider.System, Ct);

        for (var i = 0; i < 3; i++)
        {
            using var response = await auth.Http.GetAsync("whoami", Ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        Assert.Equal(4, WhoAmIRequests - before); // one refused try, then three straight hits
    }

    [Fact]
    public async Task Without_a_working_key_it_falls_back_to_the_password_session()
    {
        await LoginAsync();

        var (me, requests) = await WhoAmIAsync(AuthOptions.Default, _stranger);

        Assert.Equal(new WhoAmIResponse("alice", "pwd"), me);
        Assert.Equal(2, requests); // the refused key, then the bearer token
    }

    [Fact]
    public async Task A_working_key_is_preferred_over_the_password_session()
    {
        await LoginAsync();
        var token = Store.Get(Authority)!.RefreshToken;

        var (me, _) = await WhoAmIAsync(AuthOptions.Default, _enrolled);

        Assert.Equal("sshkey", me.Method);
        Assert.Equal(token, Store.Get(Authority)!.RefreshToken); // the password session wasn't touched
    }

    [Fact]
    public async Task With_no_agent_and_no_session_it_says_not_logged_in()
    {
        var error = await FailsAsync(AuthOptions.Default);

        Assert.Contains($"Not logged in to {Authority}", error.Message, StringComparison.Ordinal);
        Assert.Contains("sshpoc login", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_only_unknown_keys_and_no_session_it_explains_what_to_do()
    {
        var error = await FailsAsync(AuthOptions.Default, _stranger);

        Assert.Contains("accepted none of the 1 agent key(s)", error.Message, StringComparison.Ordinal);
        Assert.Contains("sshpoc account keys add", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Key_uses_only_that_key()
    {
        await LoginAsync();

        var (me, requests) = await WhoAmIAsync(new AuthOptions(KeyFingerprint: _enrolled.PublicKey.Fingerprint), _stranger, _enrolled);
        Assert.Equal(_enrolled.PublicKey.Fingerprint, me.Fingerprint);
        Assert.Equal(1, requests);

        // A key the server doesn't know: no other key and no password fallback.
        var before = WhoAmIRequests;
        await FailsAsync(new AuthOptions(KeyFingerprint: _stranger.PublicKey.Fingerprint), _stranger, _enrolled);
        Assert.Equal(1, WhoAmIRequests - before);
    }

    [Fact]
    public async Task Key_that_the_agent_does_not_hold_is_an_error_before_anything_is_sent()
    {
        var before = Host.Log.Paths.Count;

        var error = await FailsAsync(new AuthOptions(KeyFingerprint: _enrolled.PublicKey.Fingerprint), _stranger);

        Assert.Contains($"the agent has no key {_enrolled.PublicKey.Fingerprint}", error.Message, StringComparison.Ordinal);
        Assert.Equal(before, Host.Log.Paths.Count);
    }

    [Fact]
    public async Task Auth_password_skips_the_keys()
    {
        await LoginAsync();

        var (me, requests) = await WhoAmIAsync(new AuthOptions(AuthMethod.Password), _enrolled);

        Assert.Equal("pwd", me.Method);
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task Auth_key_never_uses_the_password_session()
    {
        await LoginAsync();

        var (me, _) = await WhoAmIAsync(new AuthOptions(AuthMethod.Key), _stranger, _enrolled);
        Assert.Equal("sshkey", me.Method);

        await FailsAsync(new AuthOptions(AuthMethod.Key), _stranger);
    }

    [Fact]
    public async Task Auth_password_without_a_session_says_not_logged_in()
    {
        var error = await FailsAsync(new AuthOptions(AuthMethod.Password), _enrolled);

        Assert.Contains("Not logged in", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Auth_key_without_an_agent_is_an_error()
    {
        var error = await Assert.ThrowsAsync<NotAuthenticatedException>(() =>
            ClientAuth.CreateAsync(Pinned, new AuthOptions(AuthMethod.Key), new AgentKeySource(transport: null), Store, TimeProvider.System, Ct));

        Assert.Contains("no ssh-agent configured", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Auto_without_an_agent_uses_the_password_session()
    {
        await LoginAsync();
        using var auth = await ClientAuth.CreateAsync(Pinned, AuthOptions.Default, new AgentKeySource(transport: null), Store, TimeProvider.System, Ct);

        using var response = await auth.Http.GetAsync("whoami", Ct);

        Assert.Equal("pwd", (await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.WhoAmIResponse, Ct))!.Method);
    }

    [Fact]
    public async Task A_signed_request_with_a_body_is_resent_with_each_key_tried()
    {
        using var second = TestSigners.Ed25519();
        string id;
        using (var lookup = await ClientAuth.CreateAsync(Pinned, AuthOptions.Default, new FixedKeys(_enrolled), Store, TimeProvider.System, Ct))
        using (var account = await lookup.Http.GetAsync("account", Ct))
        {
            id = (await account.Content.ReadFromJsonAsync(ContractsJsonContext.Default.AccountResponse, Ct))!.Id;
        }

        // A fresh store, so the stranger is tried first and refused: the body must be buffered to be sent twice.
        using var auth = await ClientAuth.CreateAsync(Pinned, AuthOptions.Default, new FixedKeys(_stranger, _enrolled), new SessionStore(_config.File("other.json")), TimeProvider.System, Ct);
        using var response = await auth.Http.PostAsJsonAsync("account/keys", await Signed.ProofAsync(second, Authority, id, Host.CertSha256), ContractsJsonContext.Default.AddKeyRequest, Ct);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(2, auth.Handler.Attempts);
    }
}
