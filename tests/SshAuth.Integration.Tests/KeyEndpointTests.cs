using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 5.2: <c>POST /account/keys</c> with proof of possession (§8), <c>DELETE /account/keys/{fp}</c>, and keys in <c>GET /account</c>.</summary>
[Trait("Roadmap", "5.2")]
public sealed class KeyEndpointTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private readonly ManualClock _clock = new();
    private TestHost? _host;
    private AccountApi? _api;
    private AccessTokenResponse? _alice;
    private AccountResponse? _account;

    private TestHost Host => _host!;

    private AccountApi Api => _api!;

    private string Token => _alice!.AccessToken;

    private string AccountId => _account!.Id;

    private string Authority => $"127.0.0.1:{Host.Port}";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b => b.Services.AddSingleton<TimeProvider>(_clock));
        _api = new AccountApi(Host.BaseAddress);
        _alice = await Api.SignUpAsync("alice");
        _account = await GetAccountAsync(Token);
    }

    public async ValueTask DisposeAsync()
    {
        Api.Dispose();
        await Host.DisposeAsync();
        _config.Dispose();
    }

    private async Task<AccountResponse> GetAccountAsync(string token)
    {
        using var response = await Api.GetAsync("account", token);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await AccountApi.ReadAsync(response, ContractsJsonContext.Default.AccountResponse);
    }

    private Task<AddKeyRequest> ProofAsync(SshAuth.Agent.ISshSigner key, string? accountId = null, string? authority = null, string? cert = null, long? ts = null, string? nonce = null, string comment = "laptop", Core.Ssh.SshPublicKey? claimed = null, string ns = KeyEnrollment.Namespace) =>
        Signed.ProofAsync(key, authority ?? Authority, accountId ?? AccountId, cert ?? Host.CertSha256, ts ?? _clock.GetUtcNow().ToUnixTimeSeconds(), nonce, comment, claimed, ns);

    private async Task<HttpResponseMessage> AddAsync(AddKeyRequest request, string? token = null) => await Signed.PostKeyAsync(Api.Http, token ?? Token, request);

    private async Task AssertRefusedAsync(AddKeyRequest request, string logged, HttpStatusCode status = HttpStatusCode.BadRequest)
    {
        using var response = await AddAsync(request);
        Assert.Equal(status, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.True(Host.Logs.Contains(logged), $"expected '{logged}' in the server log:\n{string.Join('\n', Host.Logs.Lines.Select(l => l.Message))}");
        Assert.Empty((await GetAccountAsync(Token)).Keys);
    }

    [Fact]
    public async Task A_valid_proof_adds_the_key()
    {
        using var key = TestSigners.Ed25519();

        using var response = await AddAsync(await ProofAsync(key));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var added = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.AccountKey);
        Assert.Equal(key.PublicKey.Fingerprint, added.Fingerprint);
        Assert.Equal("ssh-ed25519", added.KeyType);
        Assert.Equal("laptop", added.Comment);
        Assert.Null(added.LastUsedAt);

        var account = await GetAccountAsync(Token);
        Assert.Equal(added, Assert.Single(account.Keys));
        Assert.Equal("alice", account.Username);
        Assert.True(Host.Logs.Contains($"Key {key.PublicKey.Fingerprint} added to 'alice'"));
    }

    [Theory]
    [InlineData("ecdsa-p256")]
    [InlineData("ecdsa-p384")]
    [InlineData("ecdsa-p521")]
    [InlineData("rsa-2048")]
    [InlineData("rsa-3072")]
    public async Task Every_supported_key_type_can_be_added(string vector)
    {
        using var key = TestSigners.Vector(vector);

        using var response = await AddAsync(await ProofAsync(key));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Fact]
    public async Task The_account_id_is_stable_and_unique()
    {
        using var bobApi = new AccountApi(Host.BaseAddress);
        var bob = await GetAccountAsync((await bobApi.SignUpAsync("bob")).AccessToken);

        Assert.Equal(AccountId, (await GetAccountAsync(Token)).Id);
        Assert.NotEqual(AccountId, bob.Id);
        Assert.False(string.IsNullOrEmpty(AccountId));
    }

    [Fact]
    public async Task A_proof_made_for_another_account_is_rejected()
    {
        using var bobApi = new AccountApi(Host.BaseAddress);
        var bob = await GetAccountAsync((await bobApi.SignUpAsync("bob")).AccessToken);
        using var key = TestSigners.Ed25519();

        await AssertRefusedAsync(await ProofAsync(key, accountId: bob.Id), "proof check failed (BadSignature)");
    }

    [Fact]
    public async Task A_proof_made_for_another_server_is_rejected()
    {
        using var key = TestSigners.Ed25519();

        await AssertRefusedAsync(await ProofAsync(key, authority: "other.example:443"), "proof check failed (BadSignature)");
    }

    [Fact]
    public async Task A_proof_made_for_another_certificate_is_rejected()
    {
        using var key = TestSigners.Ed25519();

        await AssertRefusedAsync(await ProofAsync(key, cert: TlsCertificateHash.Compute([1, 2, 3])), "proof check failed (BadSignature)");
    }

    [Fact]
    public async Task A_proof_signed_by_another_key_is_rejected()
    {
        using var claimed = TestSigners.Ed25519();
        using var signer = TestSigners.Ed25519();

        await AssertRefusedAsync(await ProofAsync(signer, claimed: claimed.PublicKey), "proof check failed (KeyMismatch)");
    }

    [Fact]
    public async Task A_proof_in_another_namespace_is_rejected()
    {
        using var key = TestSigners.Ed25519();

        await AssertRefusedAsync(await ProofAsync(key, ns: SignedRequest.Namespace), "proof check failed (NamespaceMismatch");
    }

    [Theory]
    [InlineData(-61)]
    [InlineData(61)]
    public async Task A_stale_or_future_timestamp_is_rejected(int offsetSeconds)
    {
        using var key = TestSigners.Ed25519();

        await AssertRefusedAsync(await ProofAsync(key, ts: _clock.GetUtcNow().ToUnixTimeSeconds() + offsetSeconds), "stale timestamp");
    }

    [Fact]
    public async Task A_timestamp_within_the_skew_is_accepted()
    {
        using var key = TestSigners.Ed25519();

        using var response = await AddAsync(await ProofAsync(key, ts: _clock.GetUtcNow().ToUnixTimeSeconds() - 60));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Fact]
    public async Task A_reused_nonce_is_rejected()
    {
        using var first = TestSigners.Ed25519();
        using var second = TestSigners.Ed25519();
        var nonce = SignedRequest.NewNonce();
        using (var ok = await AddAsync(await ProofAsync(first, nonce: nonce)))
        {
            Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        }

        using var replay = await AddAsync(await ProofAsync(second, nonce: nonce));

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.True(Host.Logs.Contains($"replayed nonce {nonce}"));
        Assert.Single((await GetAccountAsync(Token)).Keys);
    }

    [Fact]
    public async Task Replaying_the_same_request_is_rejected()
    {
        using var key = TestSigners.Ed25519();
        var request = await ProofAsync(key);
        using (var ok = await AddAsync(request))
        {
            Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        }

        using var replay = await AddAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode); // the nonce, before the key is even looked at
    }

    [Fact]
    public async Task A_malformed_nonce_is_rejected()
    {
        using var key = TestSigners.Ed25519();

        await AssertRefusedAsync(await ProofAsync(key, nonce: "short"), "malformed nonce");
    }

    [Fact]
    public async Task A_key_on_another_account_is_409()
    {
        using var key = TestSigners.Ed25519();
        using (var ok = await AddAsync(await ProofAsync(key)))
        {
            Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        }

        using var bobApi = new AccountApi(Host.BaseAddress);
        var bobToken = (await bobApi.SignUpAsync("bob")).AccessToken;
        var bob = await GetAccountAsync(bobToken);

        using var response = await AddAsync(await ProofAsync(key, accountId: bob.Id), bobToken);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Empty((await GetAccountAsync(bobToken)).Keys);
        Assert.Single((await GetAccountAsync(Token)).Keys);
    }

    [Fact]
    public async Task Adding_the_same_key_twice_is_409()
    {
        using var key = TestSigners.Ed25519();
        using (var ok = await AddAsync(await ProofAsync(key)))
        {
            Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        }

        using var again = await AddAsync(await ProofAsync(key));

        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
    }

    [Fact]
    public async Task Rsa_under_2048_bits_is_rejected_even_with_a_valid_proof()
    {
        using var key = new RsaTestSigner(1024);

        await AssertRefusedAsync(await ProofAsync(key), "RSA key of 1024 bits");
        using var response = await AddAsync(await ProofAsync(key));
        var problem = await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse);
        Assert.Equal("Key too weak", problem.Title);
    }

    [Theory]
    [InlineData("""{"publicKey":"ssh-ed25519 AAAA","comment":"x","ts":1}""")] // missing members
    [InlineData("""{"publicKey":null,"comment":"x","ts":1,"nonce":"n","proof":"p"}""")]
    [InlineData("not json")]
    public async Task A_malformed_body_is_400(string body)
    {
        using var request = Signed.Request(Api.Http, HttpMethod.Post, "account/keys", body, "Bearer " + Token);

        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("ssh-ed25519 AAAA")]
    [InlineData("ssh-dss AAAAB3NzaC1kc3MAAACBAP1/U4EddRIpUt9KnC7s5Of2EbdSPO9EAMMeP4C2USZpRV1AIlH7WT2NWPq/xfW6MPbLm1Vs14E7gB00b/JmYLdrmVClpJ+f6AR7ECLCT7up1/63xhv4O1fnxqimFQ8E+4P208UewwI1VBNaFpEy9nXzrith1yrv8iIDGZ3RSAHHAAAAFQCXYFCPFSMLzLKSuYKi64QL8Fgc9QAAAIEA9+GghdabPd7LvKtcNrhXuXmUr7v6OuqC+VdMCz0HgmdRWVeOutRZT+ZxBxCBgLRJFnEj6EwoFhO3zwkyjMim4TwWeotUfI0o4KOuHiuzpnWRbqN/C/ohNWLx+2J6ASQ7zKTxvqhRkImog9/hWuWfBpKLZl6Ae1UlZAFMO/7PSSoAAACBAKKSU2PFl/qOLxIwmBZPPIcJshVe7bVUpFvyl3BbJDow8rXfskl8wO63OzP/qLmcJM0+JbcRU/53JjwPEWwIdo95yFVeOH27cz6QVEZr+DKYIuHE1VgTqLM9X4GkG5X6KfnzKNsRlFTomR2dRhXvKDu/xPYP3PcGh+N7cTTCtnmx")]
    [InlineData("not a key")]
    public async Task An_unsupported_or_malformed_public_key_is_400(string publicKey)
    {
        using var response = await AddAsync(new AddKeyRequest(publicKey, "", _clock.GetUtcNow().ToUnixTimeSeconds(), SignedRequest.NewNonce(), "AAAA"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("Invalid public key", (await AccountApi.ReadAsync(response, ContractsJsonContext.Default.ProblemResponse)).Title);
    }

    [Fact]
    public async Task A_comment_with_control_characters_or_too_long_is_400()
    {
        using var key = TestSigners.Ed25519();

        using var control = await AddAsync(await ProofAsync(key, comment: "a\u0007b"));
        using var tooLong = await AddAsync(await ProofAsync(key, comment: new string('x', 257)));

        Assert.Equal(HttpStatusCode.BadRequest, control.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);
    }

    [Fact]
    public async Task Without_authentication_adding_is_401()
    {
        using var key = TestSigners.Ed25519();
        using var request = Signed.Request(Api.Http, HttpMethod.Post, "account/keys", "{}", authorization: null);

        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Remove_is_204_and_the_key_is_gone()
    {
        using var key = TestSigners.Vector("ed25519"); // its fingerprint has '/' and '+', which must survive the URL
        using (var ok = await AddAsync(await ProofAsync(key)))
        {
            Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        }

        Assert.Contains('/', key.PublicKey.Fingerprint);
        Assert.Contains('+', key.PublicKey.Fingerprint);
        using var request = Signed.Request(Api.Http, HttpMethod.Delete, "account/keys/" + Uri.EscapeDataString(key.PublicKey.Fingerprint), null, "Bearer " + Token);
        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty((await GetAccountAsync(Token)).Keys);
    }

    [Fact]
    public async Task Removing_a_key_that_is_not_on_the_account_is_404_and_leaves_others_alone()
    {
        using var key = TestSigners.Ed25519();
        using (var ok = await AddAsync(await ProofAsync(key)))
        {
            Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        }

        using var bobApi = new AccountApi(Host.BaseAddress);
        var bobToken = (await bobApi.SignUpAsync("bob")).AccessToken;

        using var request = Signed.Request(Api.Http, HttpMethod.Delete, "account/keys/" + Uri.EscapeDataString(key.PublicKey.Fingerprint), null, "Bearer " + bobToken);
        using var response = await Api.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Single((await GetAccountAsync(Token)).Keys);
    }

    [Fact]
    public async Task Get_account_lists_keys_in_the_order_they_were_added()
    {
        using var a = TestSigners.Ed25519();
        using var b = TestSigners.Vector("ecdsa-p256");
        foreach (var key in new SshAuth.Agent.ISshSigner[] { a, b })
        {
            using var response = await AddAsync(await ProofAsync(key, comment: key.PublicKey.KeyType));
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        }

        var account = await GetAccountAsync(Token);

        Assert.Equal([a.PublicKey.Fingerprint, b.PublicKey.Fingerprint], account.Keys.Select(k => k.Fingerprint));
        Assert.Equal(["ssh-ed25519", "ecdsa-sha2-nistp256"], account.Keys.Select(k => k.Comment));
        Assert.True(account.PasswordLoginEnabled);
        Assert.True(account.HasPassword);
    }

    [Fact]
    public async Task The_response_never_echoes_the_proof()
    {
        using var key = TestSigners.Ed25519();
        var request = await ProofAsync(key);

        using var response = await AddAsync(request);

        Assert.DoesNotContain(request.Proof, await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        _ = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.AccountKey, Ct);
    }
}
