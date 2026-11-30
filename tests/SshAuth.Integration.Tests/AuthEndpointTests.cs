using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Contracts;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 4.3: <c>/auth/register</c>, <c>/auth/login</c> and <c>/auth/refresh</c> (§7.1, §7.2).</summary>
[Trait("Roadmap", "4.3")]
public sealed class AuthEndpointTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private readonly ManualClock _clock = new();
    private TestHost? _host;
    private AccountApi? _api;

    private AccountApi Api => _api!;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b =>
        {
            b.Configuration["SshAuth:AuthRateLimitPermits"] = "1000";
            b.Services.AddSingleton<TimeProvider>(_clock);
        });
        _api = new AccountApi(_host.BaseAddress);
    }

    public async ValueTask DisposeAsync()
    {
        _api?.Dispose();
        await _host!.DisposeAsync();
        _config.Dispose();
    }

    private static Task<string> BodyAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

    [Fact]
    public async Task Register_returns_201_with_the_stored_name()
    {
        using var response = await Api.RegisterAsync("alice");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(new RegisterResponse("alice"), await AccountApi.ReadAsync(response, ContractsJsonContext.Default.RegisterResponse));
    }

    [Theory]
    [InlineData("alice")]
    [InlineData("ALICE")]
    [InlineData(" Alice")]
    public async Task A_taken_name_is_409_in_any_case(string again)
    {
        using (var first = await Api.RegisterAsync("alice"))
        {
            Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        }

        using var response = await Api.RegisterAsync(again, "another password 123");

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(409, (await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse)).Status);
        Assert.NotNull(await Api.LoginOkAsync("alice")); // the first password still works
    }

    [Fact]
    public async Task Concurrent_registrations_of_one_name_create_one_account()
    {
        var responses = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Api.RegisterAsync("alice", $"password number {i}")));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Created);
        Assert.All(responses.Where(r => r.StatusCode != HttpStatusCode.Created), r => Assert.Equal(HttpStatusCode.Conflict, r.StatusCode));
        foreach (var response in responses)
        {
            response.Dispose();
        }
    }

    [Fact]
    public async Task An_invalid_name_reports_every_rule_it_breaks()
    {
        using var response = await Api.RegisterAsync("x!");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse);
        Assert.Equal(400, problem.Status);
        Assert.Contains("InvalidUserNameLength", problem.Errors!.Keys);
        Assert.Contains("InvalidUserName", problem.Errors!.Keys);
        Assert.All(problem.Errors.Values, messages => Assert.NotEmpty(Assert.Single(messages)));
    }

    [Fact]
    public async Task An_invalid_password_reports_identitys_error()
    {
        // Identity checks the password before the name, so this reports only the password.
        using var response = await Api.RegisterAsync("x!", "short");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse);
        Assert.Equal(["Passwords must be at least 12 characters."], problem.Errors!["PasswordTooShort"]);
    }

    [Theory]
    [InlineData("auth/register", "not json", "application/json")]
    [InlineData("auth/register", "{}", "application/json")]
    [InlineData("auth/register", """{"username":"alice"}""", "application/json")]
    [InlineData("auth/register", """{"username":null,"password":"correct horse battery"}""", "application/json")]
    [InlineData("auth/register", """{"username":"alice","password":"correct horse battery"}""", "text/plain")]
    [InlineData("auth/login", "[]", "application/json")]
    [InlineData("auth/login", """{"username":"alice","password":7}""", "application/json")]
    [InlineData("auth/refresh", "{}", "application/json")]
    [InlineData("auth/refresh", """{"refreshToken":null}""", "application/json")]
    public async Task Malformed_bodies_are_400(string path, string body, string contentType)
    {
        using var response = await Api.PostRawAsync(path, body, contentType);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Every_login_failure_gets_an_identical_401()
    {
        await Api.SignUpAsync();
        await Api.SignUpAsync("bob");

        using var wrongPassword = await Api.LoginAsync("alice", "not the password");
        using var unknownUser = await Api.LoginAsync("nobody", AccountApi.Password);
        for (var i = 0; i < 5; i++)
        {
            using var _ = await Api.LoginAsync("bob", "wrong password!");
        }

        using var lockedOut = await Api.LoginAsync("bob", AccountApi.Password);

        var expected = await BodyAsync(wrongPassword);
        foreach (var response in new[] { wrongPassword, unknownUser, lockedOut })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal(expected, await BodyAsync(response));
        }

        Assert.DoesNotContain("alice", expected, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_user_login_takes_as_long_as_a_wrong_password()
    {
        await Api.SignUpAsync();

        async Task<double> TimeAsync(string username)
        {
            var watch = Stopwatch.StartNew();
            using var response = await Api.LoginAsync(username, "not the password");
            watch.Stop();
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            return watch.Elapsed.TotalMilliseconds;
        }

        // Warm up both paths (JIT, connection, EF query caches), then interleave the measurements.
        // Every 4th wrong password is followed by a correct login so the account never locks out.
        await TimeAsync("alice");
        await TimeAsync("nobody");
        await Api.LoginOkAsync();
        var known = new List<double>();
        var unknown = new List<double>();
        for (var i = 0; i < 12; i++)
        {
            known.Add(await TimeAsync("alice"));
            unknown.Add(await TimeAsync($"nobody{i}"));
            if (i % 4 == 3)
            {
                await Api.LoginOkAsync();
            }
        }

        static double Median(List<double> values) => values.Order().ElementAt(values.Count / 2);
        var ratio = Median(unknown) / Median(known);

        // Without the dummy hash an unknown user answers in about 1 ms against tens of ms for a
        // real PBKDF2 check, a ratio far below 0.5.
        Assert.True(ratio is > 0.5 and < 2, $"unknown {Median(unknown):F1} ms vs wrong password {Median(known):F1} ms (ratio {ratio:F2})");
    }

    [Fact]
    public async Task Login_returns_identitys_bearer_token_response()
    {
        var tokens = await Api.SignUpAsync();

        Assert.Equal("Bearer", tokens.TokenType);
        Assert.Equal(15 * 60, tokens.ExpiresIn);
        Assert.False(string.IsNullOrEmpty(tokens.AccessToken));
        Assert.False(string.IsNullOrEmpty(tokens.RefreshToken));
    }

    [Fact]
    public async Task Refresh_issues_new_tokens_that_work()
    {
        var first = await Api.SignUpAsync();

        using var response = await Api.RefreshAsync(first.RefreshToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var second = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.AccessTokenResponse);
        Assert.NotEqual(first.RefreshToken, second.RefreshToken);
        using var whoami = await Api.GetAsync("whoami", second.AccessToken);
        Assert.Equal("alice", (await AccountApi.ReadAsync(whoami, ContractsJsonContext.Default.WhoAmIResponse)).Username);
        using var again = await Api.RefreshAsync(second.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }

    [Fact]
    public async Task A_used_refresh_token_is_401()
    {
        var tokens = await Api.SignUpAsync();
        using (var first = await Api.RefreshAsync(tokens.RefreshToken))
        {
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        }

        using var second = await Api.RefreshAsync(tokens.RefreshToken);

        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
    }

    [Fact]
    public async Task Concurrent_redemptions_of_one_refresh_token_succeed_once()
    {
        var tokens = await Api.SignUpAsync();

        var responses = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Api.RefreshAsync(tokens.RefreshToken)));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.OK);
        Assert.All(responses.Where(r => r.StatusCode != HttpStatusCode.OK), r => Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode));
        foreach (var response in responses)
        {
            response.Dispose();
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("CfDJ8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task A_garbage_refresh_token_is_401(string token)
    {
        using var response = await Api.RefreshAsync(token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task An_access_token_is_not_a_refresh_token()
    {
        var tokens = await Api.SignUpAsync();

        using var response = await Api.RefreshAsync(tokens.AccessToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task An_expired_refresh_token_is_401()
    {
        var tokens = await Api.SignUpAsync();
        _clock.Advance(TimeSpan.FromDays(7) + TimeSpan.FromSeconds(1));

        using var response = await Api.RefreshAsync(tokens.RefreshToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}

/// <summary>Roadmap 4.3: the rate limit on register and login.</summary>
[Trait("Roadmap", "4.3")]
public sealed class AuthRateLimitTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private TestHost? _host;

    public async ValueTask InitializeAsync() =>
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b => b.Configuration["SshAuth:AuthRateLimitPermits"] = "3");

    public async ValueTask DisposeAsync()
    {
        await _host!.DisposeAsync();
        _config.Dispose();
    }

    [Fact]
    public async Task Register_and_login_share_a_per_address_limit_and_then_get_429()
    {
        using var api = new AccountApi(_host!.BaseAddress);
        using (var register = await api.RegisterAsync("alice"))
        {
            Assert.Equal(HttpStatusCode.Created, register.StatusCode);
        }

        for (var i = 0; i < 2; i++)
        {
            using var login = await api.LoginAsync("alice", "wrong password!!");
            Assert.Equal(HttpStatusCode.Unauthorized, login.StatusCode);
        }

        using var limited = await api.LoginAsync("alice");
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(429, (await AccountApi.ReadAsync(limited, ContractsJsonContext.Default.ProblemResponse)).Status);
        using var registerLimited = await api.RegisterAsync("bob");
        Assert.Equal(HttpStatusCode.TooManyRequests, registerLimited.StatusCode);
    }

    [Fact]
    public async Task Refresh_and_other_endpoints_are_not_limited()
    {
        using var api = new AccountApi(_host!.BaseAddress);

        for (var i = 0; i < 6; i++)
        {
            using var refresh = await api.RefreshAsync("garbage");
            Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
            using var health = await api.GetAsync("health", null);
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        }
    }
}
