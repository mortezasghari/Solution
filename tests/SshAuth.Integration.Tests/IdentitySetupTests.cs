using System.Net;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Contracts;
using SshAuth.Server.Accounts;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 4.2: username and password rules, lockout, and tokens across a restart.</summary>
[Trait("Roadmap", "4.2")]
public sealed class IdentitySetupTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private TestHost? _host;
    private AccountApi? _api;

    private TestHost Host => _host!;

    private AccountApi Api => _api!;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b => b.Configuration["SshAuth:AuthRateLimitPermits"] = "1000");
        _api = new AccountApi(Host.BaseAddress);
    }

    public async ValueTask DisposeAsync()
    {
        _api?.Dispose();
        if (_host is not null)
        {
            await _host.DisposeAsync();
        }

        _config.Dispose();
    }

    [Theory]
    [InlineData("alice", "alice")]
    [InlineData("Alice", "alice")] // compared case-insensitively by storing lowercase
    [InlineData("abc", "abc")]
    [InlineData("a.b-c_d", "a.b-c_d")]
    [InlineData("0day", "0day")]
    [InlineData("  bob  ", "bob")]
    [InlineData("abcdefghijklmnopqrstuvwxyz012345", "abcdefghijklmnopqrstuvwxyz012345")] // 32
    public async Task Accepted_usernames(string typed, string stored)
    {
        using var response = await Api.RegisterAsync(typed);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(stored, (await AccountApi.ReadAsync(response, ContractsJsonContext.Default.RegisterResponse)).Username);
    }

    [Theory]
    [InlineData("", "InvalidUserNameLength")]
    [InlineData("ab", "InvalidUserNameLength")]
    [InlineData("abcdefghijklmnopqrstuvwxyz0123456", "InvalidUserNameLength")] // 33
    [InlineData("-alice", "InvalidUserNameStart")]
    [InlineData(".alice", "InvalidUserNameStart")]
    [InlineData("_alice", "InvalidUserNameStart")]
    [InlineData("al ice", "InvalidUserName")]
    [InlineData("alice!", "InvalidUserName")]
    [InlineData("al@ice", "InvalidUserName")]
    [InlineData("al/ice", "InvalidUserName")]
    [InlineData("ålice", "InvalidUserName")]
    [InlineData("аlice", "InvalidUserName")] // Cyrillic a: a look-alike of "alice"
    [InlineData("alice​", "InvalidUserName")] // zero-width space
    public async Task Rejected_usernames(string username, string code)
    {
        using var response = await Api.RegisterAsync(username);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse);
        Assert.Contains(code, problem.Errors!.Keys);
    }

    [Theory]
    [InlineData("aaaaaaaaaaaa")] // 12 characters, no class rules (NIST SP 800-63B)
    [InlineData("correct horse battery staple")]
    [InlineData("пароль-пароль")]
    [InlineData("🔑🔑🔑🔑🔑🔑")] // 12 UTF-16 code units
    public async Task Accepted_passwords(string password)
    {
        using var response = await Api.RegisterAsync("alice", password);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.NotNull(await Api.LoginOkAsync("alice", password));
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("elevenchars")] // 11
    public async Task Rejected_passwords(string password)
    {
        using var response = await Api.RegisterAsync("alice", password);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse);
        Assert.Contains("PasswordTooShort", problem.Errors!.Keys);
        using var login = await Api.LoginAsync("alice", password);
        Assert.Equal(HttpStatusCode.Unauthorized, login.StatusCode); // nothing was created
    }

    [Fact]
    public async Task Five_failures_lock_the_account_for_five_minutes()
    {
        await Api.SignUpAsync();

        for (var i = 0; i < 5; i++)
        {
            using var wrong = await Api.LoginAsync("alice", "wrong password " + i);
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        }

        using (var locked = await Api.LoginAsync("alice"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, locked.StatusCode); // even the right password
        }

        using var scope = Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<AppUser>>();
        var user = (await users.FindByNameAsync("alice"))!;
        var lockoutEnd = await users.GetLockoutEndDateAsync(user);
        Assert.NotNull(lockoutEnd);
        Assert.InRange(lockoutEnd.Value - DateTimeOffset.UtcNow, TimeSpan.FromMinutes(4.5), TimeSpan.FromMinutes(5));

        // Once the five minutes are over, the right password works again.
        await users.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddSeconds(-1));
        Assert.NotNull(await Api.LoginOkAsync());
    }

    [Fact]
    public async Task Four_failures_and_a_success_reset_the_count()
    {
        await Api.SignUpAsync();

        for (var round = 0; round < 2; round++)
        {
            for (var i = 0; i < 4; i++)
            {
                using var wrong = await Api.LoginAsync("alice", "wrong password " + i);
                Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
            }

            Assert.NotNull(await Api.LoginOkAsync());
        }
    }

    [Fact]
    public async Task Tokens_stay_valid_across_a_server_restart()
    {
        var tokens = await Api.SignUpAsync();
        await Host.DisposeAsync();
        _host = null;

        await using var restarted = await TestHost.StartAsync(_config.Cert(), _config.HostKey());
        using var api = new AccountApi(restarted.BaseAddress);

        using (var whoami = await api.GetAsync("whoami", tokens.AccessToken))
        {
            Assert.Equal(HttpStatusCode.OK, whoami.StatusCode);
        }

        using var refresh = await api.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        Assert.True(Directory.EnumerateFiles(_config.File("dp-keys"), "key-*.xml").Any());
    }

    [Fact]
    public void The_key_ring_directory_is_private()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes");
            return;
        }

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(_config.File("dp-keys")));
    }
}
