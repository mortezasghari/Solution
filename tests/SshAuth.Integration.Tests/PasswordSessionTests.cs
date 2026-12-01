using System.Net;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Client.Accounts;
using SshAuth.Client.Commands;
using SshAuth.Client.Trust;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.KeyFile;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 4.6: the client's password session over the phase 3 pin.</summary>
[Trait("Roadmap", "4.6")]
public sealed class PasswordSessionTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private readonly ManualClock _serverClock = new();
    private TestHost? _host;

    private TestHost Host => _host!;

    private string KnownHosts => _config.File("known_hosts");

    private string Sessions => _config.File(Path.Combine("client", "sessions.json"));

    private string Authority => $"127.0.0.1:{Host.Port}";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync() =>
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b => b.Services.AddSingleton<TimeProvider>(_serverClock));

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync();
        _config.Dispose();
    }

    private async Task<int> LoginAsync(FixedPasswords passwords, IHostKeyPrompt? prompt = null)
    {
        var io = new AccountCommands.Io(prompt ?? new RecordingPrompt(true), passwords, new StringWriter(), new StringWriter());
        return await AccountCommands.LoginAsync(new ServerTarget(Host.BaseAddress.ToString(), KnownHosts, false), "alice", Sessions, io, Ct);
    }

    private async Task SignUpAsync()
    {
        using (var api = new AccountApi(Host.BaseAddress))
        using (var register = await api.RegisterAsync("alice"))
        {
            Assert.Equal(HttpStatusCode.Created, register.StatusCode);
        }

        Assert.Equal(0, await LoginAsync(new FixedPasswords(false, AccountApi.Password)));
    }

    private int Count(string path) => Host.Log.Paths.Count(p => p == path);

    [Fact]
    public async Task Refresh_runs_once_when_the_server_says_the_access_token_expired()
    {
        await SignUpAsync();
        using var pinned = await PinnedServer.ConnectAsync(Host.BaseAddress, new KnownHostsStore(KnownHosts), new RecordingPrompt(false), Ct);
        var store = new SessionStore(Sessions);
        using var session = new PasswordSession(pinned.Http, store, Authority, store.Get(Authority)!, TimeProvider.System);
        using var http = pinned.CreateClient(new BearerHandler(session));

        for (var i = 0; i < 3; i++)
        {
            using var ok = await http.GetAsync("whoami", Ct);
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        Assert.Equal(1, session.RefreshCount); // each run starts with one refresh, then reuses the token
        Assert.Equal(1, Count("/auth/refresh"));

        // The server's clock runs ahead, so the client's copy of the expiry is wrong: it learns from the 401.
        _serverClock.Advance(TimeSpan.FromMinutes(16));
        var whoamiBefore = Count("/whoami");
        using (var afterExpiry = await http.GetAsync("whoami", Ct))
        {
            Assert.Equal(HttpStatusCode.OK, afterExpiry.StatusCode);
        }

        Assert.Equal(2, session.RefreshCount);
        Assert.Equal(2, Count("/auth/refresh"));
        Assert.Equal(whoamiBefore + 2, Count("/whoami")); // the refused request and its one retry

        using var next = await http.GetAsync("whoami", Ct);
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
        Assert.Equal(2, session.RefreshCount);
    }

    [Fact]
    public async Task A_token_near_its_expiry_is_refreshed_before_it_is_sent()
    {
        await SignUpAsync();
        using var pinned = await PinnedServer.ConnectAsync(Host.BaseAddress, new KnownHostsStore(KnownHosts), new RecordingPrompt(false), Ct);
        var store = new SessionStore(Sessions);
        var clientClock = new ManualClock();
        using var session = new PasswordSession(pinned.Http, store, Authority, store.Get(Authority)!, clientClock);
        using var http = pinned.CreateClient(new BearerHandler(session));
        using (var first = await http.GetAsync("whoami", Ct))
        {
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        }

        clientClock.Advance(TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(31)); // inside the 30 s margin
        var whoamiBefore = Count("/whoami");
        using var second = await http.GetAsync("whoami", Ct);

        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(2, session.RefreshCount);
        Assert.Equal(whoamiBefore + 1, Count("/whoami")); // no 401 round trip
    }

    [Fact]
    public async Task Each_refresh_saves_the_new_refresh_token()
    {
        await SignUpAsync();
        var store = new SessionStore(Sessions);
        var original = store.Get(Authority)!.RefreshToken!;

        using (var pinned = await PinnedServer.ConnectAsync(Host.BaseAddress, new KnownHostsStore(KnownHosts), new RecordingPrompt(false), Ct))
        using (var session = new PasswordSession(pinned.Http, store, Authority, store.Get(Authority)!, TimeProvider.System))
        {
            await session.GetAccessTokenAsync(null, Ct);
        }

        var saved = store.Get(Authority)!.RefreshToken!;
        Assert.NotEqual(original, saved);
        using var api = new AccountApi(Host.BaseAddress);
        using (var old = await api.RefreshAsync(original))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, old.StatusCode); // spent
        }

        using var current = await api.RefreshAsync(saved);
        Assert.Equal(HttpStatusCode.OK, current.StatusCode);
    }

    [Fact]
    public async Task A_refused_refresh_token_is_reported_as_an_expired_session()
    {
        await SignUpAsync();
        var store = new SessionStore(Sessions);
        using (var api = new AccountApi(Host.BaseAddress))
        using (var stolen = await api.RefreshAsync(store.Get(Authority)!.RefreshToken!))
        {
            Assert.Equal(HttpStatusCode.OK, stolen.StatusCode); // someone else redeemed it first
        }

        using var pinned = await PinnedServer.ConnectAsync(Host.BaseAddress, new KnownHostsStore(KnownHosts), new RecordingPrompt(false), Ct);
        using var session = new PasswordSession(pinned.Http, store, Authority, store.Get(Authority)!, TimeProvider.System);

        var error = await Assert.ThrowsAsync<SessionExpiredException>(() => session.GetAccessTokenAsync(null, Ct));
        Assert.Contains("sshpoc login alice", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_password_is_sent_only_after_the_host_proof()
    {
        await SignUpAsync();

        var proof = Host.Log.Paths.ToList().IndexOf(HostProof.Path);
        var login = Host.Log.Paths.ToList().IndexOf("/auth/login");
        Assert.InRange(proof, 0, login - 1);
    }

    [Fact]
    public async Task A_declined_host_never_sees_the_password_and_the_password_is_not_even_asked_for()
    {
        var passwords = new FixedPasswords(false, AccountApi.Password);

        Assert.Equal(1, await LoginAsync(passwords, new RecordingPrompt(false)));

        Assert.Equal(0, passwords.Calls);
        Assert.DoesNotContain("/auth/login", Host.Log.Paths);
        Assert.All(Host.Log.Paths, p => Assert.Equal(HostProof.Path, p));
    }

    [Fact]
    public async Task A_changed_host_key_never_sees_the_password()
    {
        var (_, other) = OpenSshKeyWriter.GenerateEd25519("old");
        File.WriteAllText(KnownHosts, $"{Authority} {other.ToText()}\n");
        var passwords = new FixedPasswords(false, AccountApi.Password);

        Assert.Equal(1, await LoginAsync(passwords, new ServerArgs.AcceptNewPrompt(new StringWriter())));

        Assert.Equal(0, passwords.Calls);
        Assert.All(Host.Log.Paths, p => Assert.Equal(HostProof.Path, p));
        Assert.False(File.Exists(Sessions));
    }
}
