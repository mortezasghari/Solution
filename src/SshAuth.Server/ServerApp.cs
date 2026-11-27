using SshAuth.Server.Tls;

namespace SshAuth.Server;

/// <summary>Builds the server. Separate from Program so integration tests can host it on real Kestrel.</summary>
public static class ServerApp
{
    public static WebApplication Create(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        configure?.Invoke(builder);
        EnsureHttpsOnly(builder.Configuration);

        builder.Services.Configure<SshAuthServerOptions>(builder.Configuration.GetSection(SshAuthServerOptions.Section));

        var options = builder.Configuration.GetSection(SshAuthServerOptions.Section).Get<SshAuthServerOptions>() ?? new SshAuthServerOptions();
        var certPath = Path.GetFullPath(options.TlsCertificatePath, builder.Environment.ContentRootPath);
        var certificate = ServerCertificate.LoadOrCreate(certPath);
        builder.Services.AddSingleton(new ServerCertificateInfo(certificate));

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.ConfigureHttpsDefaults(https => https.ServerCertificate = certificate);
        });

        var app = builder.Build();

        app.MapGet("/health", (ServerCertificateInfo cert) => Results.Ok(new { status = "ok", tlsCertSha256 = cert.Sha256Base64 }));

        return app;
    }

    /// <summary>
    /// The server never listens on plaintext HTTP: every SSH proof binds to the TLS certificate, and
    /// passwords must never cross an unencrypted connection. Fails fast at startup otherwise.
    /// </summary>
    internal static void EnsureHttpsOnly(IConfiguration configuration)
    {
        if (!string.IsNullOrEmpty(configuration["http_ports"]))
        {
            throw new InvalidOperationException("plaintext HTTP ports are not allowed ('http_ports' is set); use https URLs");
        }

        var urls = configuration["urls"];
        if (string.IsNullOrWhiteSpace(urls))
        {
            throw new InvalidOperationException("no listen URLs configured; set 'Urls' to one or more https:// URLs");
        }

        var plaintext = urls.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(url => !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (plaintext.Count > 0)
        {
            throw new InvalidOperationException($"only https:// URLs are allowed, got: {string.Join(", ", plaintext)}");
        }
    }
}
