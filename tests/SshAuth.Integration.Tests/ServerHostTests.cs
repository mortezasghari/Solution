using System.Net.Http.Json;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using SshAuth.Server;
using SshAuth.Server.Tls;

namespace SshAuth.Integration.Tests;

/// <summary>Hosts the real server on Kestrel with TLS (not TestServer), because later phases bind to the TLS certificate.</summary>
[Trait("Roadmap", "0.11")]
public sealed class ServerHostTests : IAsyncLifetime
{
    private readonly string _configDir = Directory.CreateTempSubdirectory("sshpoc-test-").FullName;
    private WebApplication? _app;

    public async ValueTask InitializeAsync()
    {
        _app = ServerApp.Create([], builder =>
        {
            builder.WebHost.UseUrls("https://127.0.0.1:0");
            builder.Configuration["SshAuth:TlsCertificatePath"] = Path.Combine(_configDir, "tls.pfx");
            builder.Configuration["SshAuth:HostKeyPath"] = Path.Combine(_configDir, "ssh_host_ed25519_key");
        });
        await _app.StartAsync(TestContext.Current.CancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        Directory.Delete(_configDir, recursive: true);
    }

    private Uri BaseAddress => new(_app!.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());

    [Fact]
    public async Task Health_over_tls_reports_the_certificate_the_client_saw()
    {
        string? seenCertHash = null;
        using var handler = new HttpClientHandler
        {
            // Phase 0: accept the self-signed cert but record it. Phase 5 replaces this with host-key pinning.
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
            {
                seenCertHash = Convert.ToBase64String(SHA256.HashData(cert!.RawData)).TrimEnd('=');
                return true;
            },
        };
        using var client = new HttpClient(handler) { BaseAddress = BaseAddress };

        var health = await client.GetFromJsonAsync<HealthResponse>("/health", TestContext.Current.CancellationToken);

        Assert.Equal("ok", health!.Status);
        Assert.NotNull(seenCertHash);
        Assert.Equal(seenCertHash, health.TlsCertSha256);
    }

    [Fact]
    public async Task Certificate_is_persisted_and_reused()
    {
        var path = Path.Combine(_configDir, "tls.pfx");
        Assert.True(File.Exists(path));

        await using var second = ServerApp.Create([], b =>
        {
            b.Configuration["SshAuth:TlsCertificatePath"] = path;
            b.Configuration["SshAuth:HostKeyPath"] = Path.Combine(_configDir, "ssh_host_ed25519_key");
        });

        Assert.Equal(
            _app!.Services.GetRequiredService<ServerCertificateInfo>().Sha256Base64,
            second.Services.GetRequiredService<ServerCertificateInfo>().Sha256Base64);
    }

    private sealed record HealthResponse(string Status, string TlsCertSha256);
}
