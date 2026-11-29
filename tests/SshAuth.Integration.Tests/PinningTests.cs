using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using SshAuth.Client.Trust;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.Server.Tls;

namespace SshAuth.Integration.Tests;

/// <summary>
/// Roadmap 3.5: after the host proof the client accepts only the proven certificate, works with the
/// self-signed one without any OS trust, re-proves after a rotation, and refuses impostors and relays.
/// </summary>
[Trait("Roadmap", "3.5")]
public sealed class PinningTests : IDisposable
{
    private readonly TempConfig _config = new();

    public void Dispose() => _config.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private KnownHostsStore Store => new(_config.File("known_hosts"));

    private static HttpRequestMessage HealthOnNewConnection()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "health");
        request.Headers.ConnectionClose = true; // the next request has to make a new TLS connection
        return request;
    }

    [Fact]
    public async Task New_connections_with_the_proven_certificate_succeed_without_any_os_trust()
    {
        await using var host = await TestHost.StartAsync(_config.Cert(), _config.HostKey());

        // The self-signed certificate isn't trusted by the OS, so a normal client refuses it...
        using (var plain = new HttpClient { BaseAddress = host.BaseAddress })
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => plain.GetAsync("health", Ct));
        }

        // ...while the pinned client accepts it, because the host key vouched for it.
        using var pinned = await PinnedServer.ConnectAsync(host.BaseAddress, Store, new RecordingPrompt(true), Ct);
        Assert.Equal(host.CertSha256, pinned.Pin.CertSha256);
        for (var i = 0; i < 3; i++)
        {
            using var response = await pinned.Http.SendAsync(HealthOnNewConnection(), Ct);
            var health = await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync(ContractsJsonContext.Default.HealthResponse, Ct);
            Assert.Equal(pinned.Pin.CertSha256, health!.TlsCertSha256);
        }

        Assert.Equal(0, pinned.ReproveCount);
    }

    [Fact]
    public async Task A_rotated_certificate_with_the_same_host_key_is_re_proved_and_the_request_continues()
    {
        PinnedServer pinned;
        int port;
        string firstCert;
        await using (var first = await TestHost.StartAsync(_config.Cert("tls-1.pfx"), _config.HostKey()))
        {
            port = first.Port;
            firstCert = first.CertSha256;
            pinned = await PinnedServer.ConnectAsync(first.BaseAddress, Store, new RecordingPrompt(true), Ct);
        }

        using (pinned)
        {
            await using var rotated = await TestHost.StartAsync(_config.Cert("tls-2.pfx"), _config.HostKey(), port);
            Assert.NotEqual(firstCert, rotated.CertSha256);

            var health = await pinned.Http.GetFromJsonAsync("health", ContractsJsonContext.Default.HealthResponse, Ct);

            Assert.Equal(rotated.CertSha256, health!.TlsCertSha256);
            Assert.Equal(rotated.CertSha256, pinned.Pin.CertSha256);
            Assert.Equal(1, pinned.ReproveCount);
            Assert.Equal([HostProof.Path, "/health"], rotated.Log.Paths); // nothing went out before the new proof
        }
    }

    [Fact]
    public async Task A_swapped_certificate_without_a_valid_proof_is_refused_and_nothing_is_sent()
    {
        PinnedServer pinned;
        int port;
        await using (var genuine = await TestHost.StartAsync(_config.Cert("tls-1.pfx"), _config.HostKey("key-1")))
        {
            port = genuine.Port;
            pinned = await PinnedServer.ConnectAsync(genuine.BaseAddress, Store, new RecordingPrompt(true), Ct);
            (await pinned.Http.SendAsync(HealthOnNewConnection(), Ct)).Dispose();
        }

        using (pinned)
        {
            // An impostor on the same host:port with its own certificate and host key.
            await using var impostor = await TestHost.StartAsync(_config.Cert("tls-2.pfx"), _config.HostKey("key-2"), port);

            await Assert.ThrowsAsync<HostKeyMismatchException>(() => pinned.Http.GetAsync("health", Ct));

            Assert.All(impostor.Log.Paths, path => Assert.Equal(HostProof.Path, path));
            Assert.Single(Store.Entries());
        }
    }

    [Fact]
    public async Task A_proof_signed_by_an_unpinned_host_key_is_refused_without_prompting()
    {
        int port;
        await using (var genuine = await TestHost.StartAsync(_config.Cert("tls-1.pfx"), _config.HostKey("key-1")))
        {
            port = genuine.Port;
            await HostVerifier.ProveAsync(genuine.BaseAddress, Store, new RecordingPrompt(true), Ct);
        }

        await using var impostor = await TestHost.StartAsync(_config.Cert("tls-2.pfx"), _config.HostKey("key-2"), port);
        var prompt = new RecordingPrompt(true);

        var ex = await Assert.ThrowsAsync<HostKeyMismatchException>(() => HostVerifier.ProveAsync(impostor.BaseAddress, Store, prompt, Ct));

        Assert.Equal(0, prompt.Calls);
        Assert.Equal(impostor.HostKey.PublicKey, ex.Presented);
        Assert.Single(Store.Entries());
    }

    [Fact]
    public async Task A_proof_relayed_through_a_tls_interceptor_is_refused()
    {
        // A man in the middle terminates TLS with its own certificate and relays the challenge to the
        // genuine server, which (configured to vouch for the proxy's name) signs it honestly. The
        // signature covers the genuine certificate, not the one the client saw, so it must fail.
        var proxyPort = TestHost.FreePort();
        await using var genuine = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), configure: b => b.Configuration["SshAuth:PublicAuthorities:0"] = $"127.0.0.1:{proxyPort}");
        await using var proxy = await RelayProxy.StartAsync(proxyPort, genuine.BaseAddress, _config.Cert("proxy.pfx"));
        var prompt = new RecordingPrompt(true);

        var ex = await Assert.ThrowsAsync<HostVerificationException>(() => HostVerifier.ProveAsync(new Uri($"https://127.0.0.1:{proxyPort}/"), Store, prompt, Ct));

        Assert.Contains(HostProof.Path, genuine.Log.Paths); // the relay really reached the genuine server
        Assert.Contains("intercepting TLS", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, prompt.Calls);
        Assert.Empty(Store.Entries());
    }

    private sealed class RelayProxy : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly HttpClient _upstream;

        private RelayProxy(WebApplication app, HttpClient upstream)
        {
            _app = app;
            _upstream = upstream;
        }

        public static async Task<RelayProxy> StartAsync(int port, Uri upstreamAddress, string certPath)
        {
            var certificate = ServerCertificate.LoadOrCreate(certPath);
#pragma warning disable CA5359 // the test MITM relays to the genuine server and doesn't care who it is
            var upstream = new HttpClient(new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } }) { BaseAddress = upstreamAddress };
#pragma warning restore CA5359
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls($"https://127.0.0.1:{port}");
            builder.WebHost.ConfigureKestrel(k => k.ConfigureHttpsDefaults(h => h.ServerCertificate = certificate));
            var app = builder.Build();
            app.MapPost(HostProof.Path, async (HttpContext context) =>
            {
                using var reader = new StreamReader(context.Request.Body);
                using var relayed = new HttpRequestMessage(HttpMethod.Post, HostProof.Path.TrimStart('/'))
                {
                    Content = new StringContent(await reader.ReadToEndAsync(), Encoding.UTF8, "application/json"),
                };
                relayed.Headers.Host = context.Request.Host.Value;
                using var response = await upstream.SendAsync(relayed);
                return Results.Content(await response.Content.ReadAsStringAsync(), "application/json", statusCode: (int)response.StatusCode);
            });
            await app.StartAsync(TestContext.Current.CancellationToken);
            return new RelayProxy(app, upstream);
        }

        public async ValueTask DisposeAsync()
        {
            await _app.DisposeAsync();
            _upstream.Dispose();
        }
    }
}
