using System.Net;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.KeyFile;

namespace SshAuth.Integration.Tests;

/// <summary>
/// Roadmap 5.4: the SshSig handler's validation (§3.3), one test per step. Every refusal is the same bare
/// <c>401</c>; only the server log says why.
/// </summary>
[Trait("Roadmap", "5.4")]
public sealed class SshSigHandlerTests : IAsyncLifetime
{
    private const int MaxBody = 4096;
    private readonly TempConfig _config = new();
    private readonly ManualClock _clock = new();
    private readonly FileKeySigner _key = TestSigners.Ed25519("enrolled");
    private TestHost? _host;
    private AccountApi? _api;
    private string? _token;

    private TestHost Host => _host!;

    private AccountApi Api => _api!;

    private HttpClient Http => Api.Http;

    private long Now => _clock.GetUtcNow().ToUnixTimeSeconds();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b =>
        {
            b.Services.AddSingleton<TimeProvider>(_clock);
            b.Configuration["SshAuth:MaxBodyBytesForSigning"] = MaxBody.ToString(System.Globalization.CultureInfo.InvariantCulture);
        });
        _api = new AccountApi(Host.BaseAddress);
        _token = (await Api.SignUpAsync("alice")).AccessToken;
        await EnrollAsync(_key);
    }

    public async ValueTask DisposeAsync()
    {
        _key.Dispose();
        Api.Dispose();
        await Host.DisposeAsync();
        _config.Dispose();
    }

    private async Task EnrollAsync(SshAuth.Agent.ISshSigner key)
    {
        using var account = await Api.GetAsync("account", _token);
        var id = (await AccountApi.ReadAsync(account, ContractsJsonContext.Default.AccountResponse)).Id;
        using var response = await Signed.PostKeyAsync(Http, _token!, await Signed.ProofAsync(key, $"127.0.0.1:{Host.Port}", id, Host.CertSha256, Now));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    private Task<HttpResponseMessage> SendAsync(
        HttpMethod? method = null,
        string path = "whoami",
        string? body = null,
        SshAuth.Agent.ISshSigner? key = null,
        long? ts = null,
        string? nonce = null,
        string? authority = null,
        string? target = null,
        string? signedBody = null,
        string? cert = null,
        Action<HttpRequestMessage>? tamper = null) =>
        Signed.SendAsync(Http, key ?? _key, cert ?? Host.CertSha256, method ?? HttpMethod.Get, path, body, ts ?? Now, nonce, authority, target, signedBody, tamper);

    /// <summary>The one refusal every failure gets: <c>401</c>, <c>WWW-Authenticate: SshSig</c>, no body. The reason is only in the log.</summary>
    private async Task AssertRefusedAsync(HttpResponseMessage response, string logged)
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal("SshSig", Assert.Single(response.Headers.WwwAuthenticate).ToString());
            Assert.Empty(await response.Content.ReadAsByteArrayAsync(Ct));
        }

        Assert.True(
            Host.Logs.Lines.Any(l => l.Category.EndsWith(nameof(SshAuth.Server.Accounts.SshSigAuthenticationHandler), StringComparison.Ordinal) && l.Message.Contains(logged, StringComparison.Ordinal)),
            $"expected '{logged}' in the handler's log:\n{string.Join('\n', Host.Logs.Lines.Select(l => $"{l.Category}: {l.Message}"))}");
    }

    [Fact]
    public async Task A_signed_request_authenticates_as_the_keys_account()
    {
        using var response = await SendAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var me = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.WhoAmIResponse);
        Assert.Equal(new WhoAmIResponse("alice", "sshkey", _key.PublicKey.Fingerprint), me);
    }

    [Fact]
    public async Task A_signed_request_records_when_the_key_was_last_used()
    {
        using (var response = await SendAsync())
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        using var account = await Api.GetAsync("account", _token);
        var key = Assert.Single((await AccountApi.ReadAsync(account, ContractsJsonContext.Default.AccountResponse)).Keys);
        Assert.Equal(_clock.GetUtcNow(), key.LastUsedAt);
    }

    [Fact]
    public async Task The_body_is_still_readable_by_the_endpoint_after_hashing()
    {
        using var second = TestSigners.Ed25519();
        using var account = await Api.GetAsync("account", _token);
        var id = (await AccountApi.ReadAsync(account, ContractsJsonContext.Default.AccountResponse)).Id;
        var proof = await Signed.ProofAsync(second, $"127.0.0.1:{Host.Port}", id, Host.CertSha256, Now);
        var body = System.Text.Json.JsonSerializer.Serialize(proof, ContractsJsonContext.Default.AddKeyRequest);

        using var response = await SendAsync(HttpMethod.Post, "account/keys", body);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Theory]
    [InlineData("SshSig")]
    [InlineData("SshSig garbage")]
    [InlineData("""SshSig keyid="k", ts="1", nonce="n" """)]
    [InlineData("""SshSig keyid="SHA256:x", ts="1", nonce="short", sig="AAAA" """)]
    [InlineData("""SshSig keyid="SHA256:x", ts="1", nonce="AAAAAAAAAAAAAAAAAAAAAA", sig="not base64!" """)]
    public async Task Step_1_a_malformed_header_is_refused(string header)
    {
        using var request = Signed.Request(Http, HttpMethod.Get, "whoami", null, header.TrimEnd());

        await AssertRefusedAsync(await Http.SendAsync(request, Ct), "malformed SshSig header");
    }

    [Fact]
    public async Task Step_1_two_authorization_headers_are_refused()
    {
        var header = await Signed.HeaderAsync(Http, _key, Host.CertSha256, HttpMethod.Get, "whoami", ts: Now);
        using var request = Signed.Request(Http, HttpMethod.Get, "whoami", null, header);
        request.Headers.TryAddWithoutValidation("Authorization", header);

        await AssertRefusedAsync(await Http.SendAsync(request, Ct), "malformed SshSig header");
    }

    [Fact]
    public async Task Step_2_an_unknown_key_is_refused()
    {
        using var stranger = TestSigners.Ed25519();

        await AssertRefusedAsync(await SendAsync(key: stranger), $"unknown key {stranger.PublicKey.Fingerprint}");
    }

    [Fact]
    public async Task Step_2_a_removed_key_is_refused()
    {
        using (var remove = Signed.Request(Http, HttpMethod.Delete, "account/keys/" + Uri.EscapeDataString(_key.PublicKey.Fingerprint), null, "Bearer " + _token))
        using (var removed = await Http.SendAsync(remove, Ct))
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }

        await AssertRefusedAsync(await SendAsync(), $"unknown key {_key.PublicKey.Fingerprint}");
    }

    [Fact]
    public async Task Step_2_a_keyid_pointing_at_another_enrolled_key_is_refused()
    {
        // keyid is only a hint: the signature must verify with the key it names.
        using var other = TestSigners.Ed25519();
        await EnrollAsync(other);
        var header = await Signed.HeaderAsync(Http, _key, Host.CertSha256, HttpMethod.Get, "whoami", ts: Now);
        using var request = Signed.Request(Http, HttpMethod.Get, "whoami", null, header.Replace(_key.PublicKey.Fingerprint, other.PublicKey.Fingerprint, StringComparison.Ordinal));

        await AssertRefusedAsync(await Http.SendAsync(request, Ct), "signature check failed (KeyMismatch)");
    }

    [Theory]
    [InlineData(-61)]
    [InlineData(61)]
    [InlineData(-100_000)]
    public async Task Step_3_a_timestamp_outside_the_window_is_refused(int offsetSeconds)
    {
        await AssertRefusedAsync(await SendAsync(ts: Now + offsetSeconds), "stale timestamp");
    }

    [Theory]
    [InlineData(-60)]
    [InlineData(60)]
    public async Task Step_3_a_timestamp_at_the_edge_of_the_window_is_accepted(int offsetSeconds)
    {
        using var response = await SendAsync(ts: Now + offsetSeconds);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Step_4_a_replayed_request_is_refused()
    {
        var header = await Signed.HeaderAsync(Http, _key, Host.CertSha256, HttpMethod.Get, "whoami", ts: Now);
        using (var first = Signed.Request(Http, HttpMethod.Get, "whoami", null, header))
        using (var ok = await Http.SendAsync(first, Ct))
        {
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        using var replay = Signed.Request(Http, HttpMethod.Get, "whoami", null, header);

        await AssertRefusedAsync(await Http.SendAsync(replay, Ct), "replayed nonce");
    }

    [Fact]
    public async Task Step_4_of_concurrent_replays_exactly_one_gets_in()
    {
        var header = await Signed.HeaderAsync(Http, _key, Host.CertSha256, HttpMethod.Get, "whoami", ts: Now);

        var responses = await Task.WhenAll(Enumerable.Range(0, 12).Select(async _ =>
        {
            using var request = Signed.Request(Http, HttpMethod.Get, "whoami", null, header);
            using var response = await Http.SendAsync(request, Ct);
            return response.StatusCode;
        }));

        Assert.Single(responses, s => s == HttpStatusCode.OK);
        Assert.Equal(11, responses.Count(s => s == HttpStatusCode.Unauthorized));
    }

    [Fact]
    public async Task Step_4_a_nonce_used_with_another_key_is_still_a_replay()
    {
        using var other = TestSigners.Ed25519();
        await EnrollAsync(other);
        var nonce = SignedRequest.NewNonce();
        using (var ok = await SendAsync(nonce: nonce))
        {
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        await AssertRefusedAsync(await SendAsync(key: other, nonce: nonce), "replayed nonce");
    }

    [Fact]
    public async Task Step_5_an_oversized_body_is_413()
    {
        var body = new string('x', MaxBody + 1);

        using var response = await SendAsync(HttpMethod.Post, "account/keys", body);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.True(Host.Logs.Contains("body larger than MaxBodyBytesForSigning"));
    }

    [Fact]
    public async Task Step_5_an_oversized_chunked_body_is_413()
    {
        var body = new string('x', MaxBody + 1);

        // No Content-Length: the limit is enforced while reading, not just from the header.
        using var response = await SendAsync(HttpMethod.Post, "account/keys", body, tamper: request =>
        {
            request.Content = new StreamContent(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(body)));
            request.Headers.TransferEncodingChunked = true;
        });

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }

    [Fact]
    public async Task Step_5_a_body_at_the_limit_is_accepted_for_hashing()
    {
        // Not valid JSON for the endpoint, so 400 from it: the point is that authentication let it through.
        using var response = await SendAsync(HttpMethod.Post, "account/keys", new string('x', MaxBody));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Step_6_a_modified_body_is_refused()
    {
        await AssertRefusedAsync(await SendAsync(HttpMethod.Post, "account/keys", body: """{"a":2}""", signedBody: """{"a":1}"""), "signature check failed (BadSignature)");
    }

    [Fact]
    public async Task Step_6_a_modified_query_is_refused()
    {
        await AssertRefusedAsync(await SendAsync(path: "whoami?x=2", target: "/whoami?x=1"), "signature check failed (BadSignature)");
    }

    [Fact]
    public async Task Step_6_a_modified_method_is_refused()
    {
        var header = await Signed.HeaderAsync(Http, _key, Host.CertSha256, HttpMethod.Get, "account/keys/x", ts: Now);
        using var request = Signed.Request(Http, HttpMethod.Delete, "account/keys/x", null, header);

        await AssertRefusedAsync(await Http.SendAsync(request, Ct), "signature check failed (BadSignature)");
    }

    [Fact]
    public async Task Step_6_the_raw_target_is_signed_not_the_decoded_one()
    {
        using (var encoded = await SendAsync(path: "whoami?q=a%20b%2Fc"))
        {
            Assert.Equal(HttpStatusCode.OK, encoded.StatusCode);
        }

        await AssertRefusedAsync(await SendAsync(path: "whoami?q=a%20b%2Fc", target: "/whoami?q=a b/c"), "signature check failed (BadSignature)");
    }

    [Fact]
    public async Task Step_6_a_request_signed_for_another_host_is_refused()
    {
        await AssertRefusedAsync(await SendAsync(authority: $"localhost:{Host.Port}"), "signature check failed (BadSignature)");
    }

    [Fact]
    public async Task Step_6_a_host_header_the_server_does_not_serve_is_refused()
    {
        await AssertRefusedAsync(
            await SendAsync(authority: $"evil.example:{Host.Port}", tamper: r => r.Headers.Host = $"evil.example:{Host.Port}"),
            "is not an authority this server serves");
    }

    [Fact]
    public async Task Step_6_a_request_signed_for_another_certificate_is_refused()
    {
        await AssertRefusedAsync(await SendAsync(cert: TlsCertificateHash.Compute([1, 2, 3])), "signature check failed (BadSignature)");
    }

    [Fact]
    public async Task Step_6_a_signature_in_another_namespace_is_refused()
    {
        // A host-proof style signature over the same canonical request: namespaces keep purposes apart.
        var uri = new Uri(Http.BaseAddress!, "whoami");
        var nonce = SignedRequest.NewNonce();
        var message = SignedRequest.BuildMessage("GET", Authority.FromUri(uri), uri.PathAndQuery, Now, nonce, SignedRequest.BodySha256([]), Host.CertSha256);
        var sig = await SshAuth.Agent.SshSigSigner.SignSshSigAsync(_key, KeyEnrollment.Namespace, message, cancellationToken: Ct);
        var header = SignedRequest.FormatHeader(new SshSigHeader(_key.PublicKey.Fingerprint, Now, nonce, Convert.ToBase64String(sig.ToBlob())));
        using var request = Signed.Request(Http, HttpMethod.Get, "whoami", null, header);

        await AssertRefusedAsync(await Http.SendAsync(request, Ct), "signature check failed (NamespaceMismatch");
    }

    [Fact]
    public async Task Every_refusal_looks_the_same_to_the_client()
    {
        using var stranger = TestSigners.Ed25519();
        HttpResponseMessage[] refusals =
        [
            await SendAsync(key: stranger),
            await SendAsync(ts: Now - 1000),
            await SendAsync(cert: "AAAA"),
            await SendAsync(path: "whoami?x=2", target: "/whoami?x=1"),
        ];

        var shapes = new List<string>();
        foreach (var response in refusals)
        {
            using (response)
            {
                var headers = string.Join(';', response.Headers.Where(h => h.Key != "Date").Select(h => $"{h.Key}={string.Join(',', h.Value)}"));
                shapes.Add($"{(int)response.StatusCode} {headers} [{await response.Content.ReadAsStringAsync(Ct)}]");
            }
        }

        Assert.Single(shapes.Distinct());
        Assert.StartsWith("401 WWW-Authenticate=SshSig []", shapes[0], StringComparison.Ordinal);
    }
}
