using System.Net;
using System.Text;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 3.3: <c>POST /.well-known/sshpoc/host-proof</c> over real TLS (protocol.md §4).</summary>
[Trait("Roadmap", "3.3")]
public sealed class HostProofEndpointTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private TestHost? _host;

    private TestHost Host => _host!;

    public async ValueTask InitializeAsync() => _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey());

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync();
        _config.Dispose();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Proof_verifies_over_the_live_certificate_hash_and_needs_no_authentication()
    {
        using var client = new RecordingClient(Host.BaseAddress);
        var challenge = HostProof.NewChallenge();

        var proof = await client.ProveAsync(challenge); // no Authorization header at all

        var hostKey = SshPublicKey.ParseText(proof.HostKey);
        Assert.Equal(Host.HostKey.PublicKey, hostKey);
        Assert.Equal(Host.CertSha256, client.SeenCertSha256);
        Assert.Equal(client.SeenCertSha256, proof.CertSha256);

        var message = HostProof.BuildMessage($"127.0.0.1:{Host.Port}", challenge, client.SeenCertSha256!);
        var signature = Convert.FromBase64String(proof.Sig);
        Assert.True(SshSig.Verify(signature, message, "sshpoc-host-v1", hostKey).IsValid);

        // Bound to its namespace, authority and certificate: change any of them and it fails.
        Assert.False(SshSig.Verify(signature, message, "sshpoc-request-v1", hostKey).IsValid);
        Assert.False(SshSig.Verify(signature, HostProof.BuildMessage($"127.0.0.1:{Host.Port + 1}", challenge, client.SeenCertSha256!), "sshpoc-host-v1", hostKey).IsValid);
        Assert.False(SshSig.Verify(signature, HostProof.BuildMessage($"127.0.0.1:{Host.Port}", challenge, new string('A', 43)), "sshpoc-host-v1", hostKey).IsValid);
    }

    [Fact]
    public async Task Each_challenge_gets_its_own_signature()
    {
        using var client = new RecordingClient(Host.BaseAddress);
        var (a, b) = (HostProof.NewChallenge(), HostProof.NewChallenge());

        var proofA = await client.ProveAsync(a);
        var proofB = await client.ProveAsync(b);

        Assert.NotEqual(proofA.Sig, proofB.Sig);
        var key = SshPublicKey.ParseText(proofA.HostKey);
        var messageB = HostProof.BuildMessage($"127.0.0.1:{Host.Port}", b, client.SeenCertSha256!);
        Assert.False(SshSig.Verify(Convert.FromBase64String(proofA.Sig), messageB, "sshpoc-host-v1", key).IsValid);
    }

    public static TheoryData<string, string> MalformedBodies => new()
    {
        { "application/json", """{"challenge":"abc"}""" },
        { "application/json", """{"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}""" },   // padded
        { "application/json", """{"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""" },    // 31 bytes
        { "application/json", """{"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""" }, // 33 bytes
        { "application/json", """{"challenge":"+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""" },   // standard base64 alphabet
        { "application/json", """{"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"}""" },   // non-canonical trailing bits
        { "application/json", """{"challenge":null}""" },
        { "application/json", "{}" },
        { "application/json", "not json" },
        { "text/plain", """{"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""" },
    };

    [Theory]
    [MemberData(nameof(MalformedBodies))]
    public async Task Malformed_challenge_is_400(string contentType, string body)
    {
        using var client = new RecordingClient(Host.BaseAddress);

        using var response = await client.Http.PostAsync(HostProof.Path.TrimStart('/'), new StringContent(body, Encoding.UTF8, contentType), Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("evil.example")]
    [InlineData("localhost")] // the server is bound to 127.0.0.1 only
    public async Task Host_names_the_server_does_not_vouch_for_are_421(string host)
    {
        using var client = new RecordingClient(Host.BaseAddress);
        using var request = new HttpRequestMessage(HttpMethod.Post, HostProof.Path.TrimStart('/'))
        {
            Content = new StringContent($$"""{"challenge":"{{HostProof.NewChallenge()}}"}""", Encoding.UTF8, "application/json"),
        };
        request.Headers.Host = $"{host}:{Host.Port}";

        using var response = await client.Http.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.MisdirectedRequest, response.StatusCode);
    }

    [Fact]
    public async Task Configured_public_authorities_replace_the_bound_addresses()
    {
        using var config = new TempConfig();
        await using var host = await TestHost.StartAsync(config.Cert(), config.HostKey(), configure: b => b.Configuration["SshAuth:PublicAuthorities:0"] = "API.Example.COM");
        using var client = new RecordingClient(host.BaseAddress);

        async Task<HttpStatusCode> StatusFor(string hostHeader)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, HostProof.Path.TrimStart('/'))
            {
                Content = new StringContent($$"""{"challenge":"{{HostProof.NewChallenge()}}"}""", Encoding.UTF8, "application/json"),
            };
            request.Headers.Host = hostHeader;
            using var response = await client.Http.SendAsync(request, Ct);
            return response.StatusCode;
        }

        Assert.Equal(HttpStatusCode.OK, await StatusFor("api.example.com"));       // canonical api.example.com:443
        Assert.Equal(HttpStatusCode.OK, await StatusFor("api.example.com:443"));
        Assert.Equal(HttpStatusCode.MisdirectedRequest, await StatusFor($"127.0.0.1:{host.Port}"));
    }
}
