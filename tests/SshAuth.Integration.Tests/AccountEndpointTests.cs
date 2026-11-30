using System.Net;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Contracts;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 4.4: <c>GET /whoami</c> and <c>GET /account</c> for bearer requests.</summary>
[Trait("Roadmap", "4.4")]
public sealed class AccountEndpointTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private readonly ManualClock _clock = new();
    private TestHost? _host;
    private AccountApi? _api;

    private AccountApi Api => _api!;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b => b.Services.AddSingleton<TimeProvider>(_clock));
        _api = new AccountApi(_host.BaseAddress);
    }

    public async ValueTask DisposeAsync()
    {
        _api?.Dispose();
        await _host!.DisposeAsync();
        _config.Dispose();
    }

    [Fact]
    public async Task Whoami_names_the_account_and_the_password_method()
    {
        var tokens = await Api.SignUpAsync("Alice");

        using var response = await Api.GetAsync("whoami", tokens.AccessToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(new WhoAmIResponse("alice", "pwd"), await AccountApi.ReadAsync(response, ContractsJsonContext.Default.WhoAmIResponse));
    }

    [Fact]
    public async Task Account_shows_the_sign_in_state()
    {
        var tokens = await Api.SignUpAsync();

        using var response = await Api.GetAsync("account", tokens.AccessToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var account = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.AccountResponse);
        Assert.Equal("alice", account.Username);
        Assert.True(account.PasswordLoginEnabled);
        Assert.True(account.HasPassword);
        Assert.Empty(account.Keys);
    }

    [Fact]
    public async Task Each_account_sees_only_itself()
    {
        var alice = await Api.SignUpAsync("alice");
        var bob = await Api.SignUpAsync("bob");

        using var a = await Api.GetAsync("account", alice.AccessToken);
        using var b = await Api.GetAsync("account", bob.AccessToken);

        Assert.Equal("alice", (await AccountApi.ReadAsync(a, ContractsJsonContext.Default.AccountResponse)).Username);
        Assert.Equal("bob", (await AccountApi.ReadAsync(b, ContractsJsonContext.Default.AccountResponse)).Username);
    }

    [Theory]
    [InlineData("whoami")]
    [InlineData("account")]
    public async Task No_token_or_a_garbage_token_is_401(string path)
    {
        using var none = await Api.GetAsync(path, null);
        using var garbage = await Api.GetAsync(path, "garbage");

        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, garbage.StatusCode);
    }

    [Fact]
    public async Task A_refresh_token_is_not_an_access_token()
    {
        var tokens = await Api.SignUpAsync();

        using var response = await Api.GetAsync("whoami", tokens.RefreshToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("whoami")]
    [InlineData("account")]
    public async Task An_expired_access_token_is_401_and_a_refresh_brings_access_back(string path)
    {
        var tokens = await Api.SignUpAsync();
        _clock.Advance(TimeSpan.FromMinutes(14));
        using (var stillValid = await Api.GetAsync(path, tokens.AccessToken))
        {
            Assert.Equal(HttpStatusCode.OK, stillValid.StatusCode);
        }

        _clock.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));

        using var expired = await Api.GetAsync(path, tokens.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);

        using var refresh = await Api.RefreshAsync(tokens.RefreshToken);
        var fresh = await AccountApi.ReadAsync(refresh, ContractsJsonContext.Default.AccessTokenResponse);
        using var again = await Api.GetAsync(path, fresh.AccessToken);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }
}

/// <summary>Roadmap 4.5: the server-wide switches <c>AllowRegistration</c> and <c>PasswordAuthentication</c> (R6).</summary>
[Trait("Roadmap", "4.5")]
public sealed class ServerSwitchTests : IDisposable
{
    private readonly TempConfig _config = new();

    private Task<TestHost> StartAsync(bool allowRegistration = true, bool passwordAuthentication = true) =>
        TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b =>
        {
            b.Configuration["SshAuth:AllowRegistration"] = allowRegistration ? "true" : "false";
            b.Configuration["SshAuth:PasswordAuthentication"] = passwordAuthentication ? "true" : "false";
        });

    [Fact]
    public async Task Register_is_403_when_registration_is_disabled()
    {
        await using var host = await StartAsync(allowRegistration: false);
        using var api = new AccountApi(host.BaseAddress);

        using var response = await api.RegisterAsync("alice");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(403, (await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse)).Status);
    }

    [Fact]
    public async Task Existing_accounts_still_log_in_when_registration_is_disabled()
    {
        await using (var open = await StartAsync())
        {
            using var api = new AccountApi(open.BaseAddress);
            await api.SignUpAsync();
        }

        await using var closed = await StartAsync(allowRegistration: false);
        using var closedApi = new AccountApi(closed.BaseAddress);
        Assert.NotNull(await closedApi.LoginOkAsync());
    }

    [Fact]
    public async Task Login_and_refresh_are_401_for_valid_credentials_when_password_authentication_is_off()
    {
        AccessTokenResponse tokens;
        string wrongPasswordBody;
        await using (var on = await StartAsync())
        {
            using var api = new AccountApi(on.BaseAddress);
            tokens = await api.SignUpAsync();
            using var wrong = await api.LoginAsync("alice", "not the password");
            wrongPasswordBody = await wrong.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        }

        await using var off = await StartAsync(passwordAuthentication: false);
        using var offApi = new AccountApi(off.BaseAddress);

        using var login = await offApi.LoginAsync("alice");
        Assert.Equal(HttpStatusCode.Unauthorized, login.StatusCode);
        Assert.Equal(wrongPasswordBody, await login.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        using var refresh = await offApi.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
    }

    public void Dispose() => _config.Dispose();
}
