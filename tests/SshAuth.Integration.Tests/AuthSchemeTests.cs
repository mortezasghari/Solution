using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Contracts;
using SshAuth.KeyFile;

namespace SshAuth.Integration.Tests;

/// <summary>
/// Roadmap 5.5: the <c>Default</c> policy scheme picks SshSig or Bearer by the <c>Authorization</c>
/// prefix, and both produce the same identity claims (architecture D12).
/// </summary>
[Trait("Roadmap", "5.5")]
public sealed class AuthSchemeTests : IAsyncLifetime
{
    private const string ClaimsPath = "/test/claims";
    private readonly TempConfig _config = new();
    private readonly FileKeySigner _key = TestSigners.Ed25519();
    private TestHost? _host;
    private AccountApi? _api;
    private string? _token;

    private TestHost Host => _host!;

    private AccountApi Api => _api!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b => b.Services.AddSingleton<IStartupFilter>(new EchoClaims()));
        _api = new AccountApi(Host.BaseAddress);
        _token = (await Api.SignUpAsync("alice")).AccessToken;
        using var account = await Api.GetAsync("account", _token);
        var id = (await AccountApi.ReadAsync(account, ContractsJsonContext.Default.AccountResponse)).Id;
        using var added = await Signed.PostKeyAsync(Api.Http, _token, await Signed.ProofAsync(_key, $"127.0.0.1:{Host.Port}", id, Host.CertSha256));
        Assert.Equal(HttpStatusCode.Created, added.StatusCode);
    }

    public async ValueTask DisposeAsync()
    {
        _key.Dispose();
        Api.Dispose();
        await Host.DisposeAsync();
        _config.Dispose();
    }

    /// <summary>Runs the default scheme itself and prints the claims it produced, one <c>type=value</c> per line.</summary>
    private sealed class EchoClaims : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Map(ClaimsPath, echo => echo.Run(async context =>
            {
                var result = await context.AuthenticateAsync();
                var lines = result.Succeeded
                    ? result.Principal!.Claims.Select(c => $"{c.Type}={c.Value}").Prepend($"scheme={result.Ticket!.AuthenticationScheme}")
                    : ["none"];
                await context.Response.WriteAsync(string.Join('\n', lines));
            }));
            next(app);
        };
    }

    private static Dictionary<string, string> Parse(string text) =>
        text.Split('\n').Where(l => l.Contains('=', StringComparison.Ordinal)).Select(l => l.Split('=', 2)).GroupBy(p => p[0]).ToDictionary(g => g.Key, g => g.Last()[1]);

    private async Task<Dictionary<string, string>> SignedClaimsAsync()
    {
        using var response = await Signed.SendAsync(Api.Http, _key, Host.CertSha256, HttpMethod.Get, ClaimsPath.TrimStart('/'));
        return Parse(await response.Content.ReadAsStringAsync(Ct));
    }

    private async Task<Dictionary<string, string>> BearerClaimsAsync()
    {
        using var response = await Api.GetAsync(ClaimsPath.TrimStart('/'), _token);
        return Parse(await response.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task Both_methods_give_the_same_account_id_and_name()
    {
        var signed = await SignedClaimsAsync();
        var bearer = await BearerClaimsAsync();

        Assert.Equal(bearer[ClaimTypes.NameIdentifier], signed[ClaimTypes.NameIdentifier]);
        Assert.Equal("alice", signed[ClaimTypes.Name]);
        Assert.Equal("alice", bearer[ClaimTypes.Name]);
    }

    [Fact]
    public async Task Each_method_says_how_it_authenticated()
    {
        var signed = await SignedClaimsAsync();
        var bearer = await BearerClaimsAsync();

        Assert.Equal("SshSig", signed["scheme"]);
        Assert.Equal("sshkey", signed["amr"]);
        Assert.Equal(_key.PublicKey.Fingerprint, signed["ssh_key_fingerprint"]);

        Assert.StartsWith("Identity.Bearer", bearer["scheme"], StringComparison.Ordinal);
        Assert.Equal("pwd", bearer["amr"]);
        Assert.False(bearer.ContainsKey("ssh_key_fingerprint"));
        Assert.True(bearer.ContainsKey("AspNet.Identity.SecurityStamp")); // checked per request in phase 6 (R5)
        Assert.False(signed.ContainsKey("AspNet.Identity.SecurityStamp"));
    }

    [Fact]
    public async Task Endpoints_see_the_same_account_through_either_method()
    {
        using var signed = await Signed.SendAsync(Api.Http, _key, Host.CertSha256, HttpMethod.Get, "account");
        using var bearer = await Api.GetAsync("account", _token);

        var a = await AccountApi.ReadAsync(signed, ContractsJsonContext.Default.AccountResponse);
        var b = await AccountApi.ReadAsync(bearer, ContractsJsonContext.Default.AccountResponse);
        Assert.Equal(b.Id, a.Id);
        Assert.Equal(b.Keys, a.Keys.Select(k => k with { LastUsedAt = b.Keys[0].LastUsedAt }));
    }

    [Fact]
    public async Task The_scheme_name_is_matched_case_insensitively()
    {
        var header = await Signed.HeaderAsync(Api.Http, _key, Host.CertSha256, HttpMethod.Get, "whoami");
        using var request = Signed.Request(Api.Http, HttpMethod.Get, "whoami", null, "sshsig" + header["SshSig".Length..]);

        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Basic YWxpY2U6cHc=")]
    [InlineData("Bearer not-a-token")]
    [InlineData("SshSigX keyid=\"x\"")]
    [InlineData("Negotiate abc")]
    public async Task Anything_else_is_401(string? authorization)
    {
        using var request = Signed.Request(Api.Http, HttpMethod.Get, "whoami", null, authorization);

        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_bearer_token_in_an_SshSig_header_does_not_authenticate()
    {
        using var request = Signed.Request(Api.Http, HttpMethod.Get, "whoami", null, "SshSig " + _token);

        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("SshSig", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
    }

    [Fact]
    public async Task Anonymous_endpoints_still_work_with_a_failed_signature()
    {
        using var request = Signed.Request(Api.Http, HttpMethod.Get, "health", null, "SshSig garbage");

        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
