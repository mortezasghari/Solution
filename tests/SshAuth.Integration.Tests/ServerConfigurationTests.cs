using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using SshAuth.Server;
using SshAuth.Server.Tls;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 0.11: HTTPS-only listening and the self-signed certificate's properties.</summary>
[Trait("Roadmap", "0.11")]
public sealed class ServerConfigurationTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("sshpoc-cert-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Theory]
    [InlineData("http://127.0.0.1:0")]
    [InlineData("https://127.0.0.1:0;http://127.0.0.1:0")]
    [InlineData("HTTP://localhost:5000")]
    public void Refuses_to_start_with_a_plaintext_url(string urls)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => ServerApp.Create([], b =>
        {
            b.WebHost.UseUrls(urls);
            b.Configuration["SshAuth:TlsCertificatePath"] = Path.Combine(_dir, "tls.pfx");
        }));

        Assert.Contains("https", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_http_ports_setting()
    {
        Assert.Throws<InvalidOperationException>(() => ServerApp.Create([], b =>
        {
            b.WebHost.UseUrls("https://127.0.0.1:0");
            b.Configuration["http_ports"] = "8080";
        }));
    }

    [Fact]
    public void Refuses_to_start_without_urls()
    {
        var config = new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build();
        Assert.Throws<InvalidOperationException>(() => ServerApp.EnsureHttpsOnly(config));
    }

    [Fact]
    public void Shipped_appsettings_listen_on_https_only()
    {
        var json = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "appsettings.json"));
        var urls = System.Text.Json.JsonDocument.Parse(json).RootElement.GetProperty("Urls").GetString()!;

        Assert.All(urls.Split(';'), url => Assert.StartsWith("https://", url, StringComparison.Ordinal));
    }

    [Fact]
    public void Generated_certificate_is_a_p256_server_cert_for_localhost()
    {
        using var cert = ServerCertificate.LoadOrCreate(Path.Combine(_dir, "tls.pfx"));

        Assert.True(cert.HasPrivateKey);
        using (var key = cert.GetECDsaPublicKey())
        {
            Assert.NotNull(key);
            Assert.Equal(256, key.KeySize);
        }

        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Contains("localhost", san.EnumerateDnsNames());
        Assert.Equal(["127.0.0.1", "::1"], san.EnumerateIPAddresses().Select(ip => ip.ToString()).Order(StringComparer.Ordinal));

        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
        Assert.Equal(["1.3.6.1.5.5.7.3.1"], eku.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value));

        Assert.False(cert.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.InRange(cert.NotAfter - cert.NotBefore, TimeSpan.FromDays(364), TimeSpan.FromDays(367));
        Assert.True(cert.NotBefore <= DateTime.Now && DateTime.Now < cert.NotAfter);
    }

    [Fact]
    public void Certificate_file_is_owner_only_on_unix()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes don't apply on Windows");
            return;
        }

        var path = Path.Combine(_dir, "tls.pfx");
        using var _ = ServerCertificate.LoadOrCreate(path);

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }

    [Fact]
    public void Existing_certificate_is_loaded_not_replaced()
    {
        var path = Path.Combine(_dir, "tls.pfx");
        using var first = ServerCertificate.LoadOrCreate(path);
        var bytes = File.ReadAllBytes(path);

        using var second = ServerCertificate.LoadOrCreate(path);

        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.Equal(first.RawData, second.RawData);
        Assert.Equal(new ServerCertificateInfo(first).Sha256Base64, Convert.ToBase64String(SHA256.HashData(second.RawData)).TrimEnd('='));
    }
}
