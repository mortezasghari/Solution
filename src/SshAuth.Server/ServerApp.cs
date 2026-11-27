using SshAuth.Server.Tls;

namespace SshAuth.Server;

/// <summary>Builds the server. Separate from Program so integration tests can host it on real Kestrel.</summary>
public static class ServerApp
{
    public static WebApplication Create(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        configure?.Invoke(builder);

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
}
