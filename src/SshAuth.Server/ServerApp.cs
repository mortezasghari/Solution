using SshAuth.Contracts;
using SshAuth.Server.Accounts;
using SshAuth.Server.Identity;
using SshAuth.Server.Tls;

namespace SshAuth.Server;

/// <summary>Builds the server. Separate from Program so integration tests can host it on real Kestrel.</summary>
public static partial class ServerApp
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

        var hostKey = ServerHostKey.LoadOrCreate(Path.GetFullPath(options.HostKeyPath, builder.Environment.ContentRootPath));
        builder.Services.AddSingleton(hostKey);
        builder.Services.AddSingleton<AuthorityPolicy>();

        AccountServices.Add(builder, options);

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.ConfigureHttpsDefaults(https => https.ServerCertificate = certificate);
        });

        var app = builder.Build();

        LogHostKey(app.Logger, hostKey.PublicKey.Fingerprint, hostKey.PublicKey.KeyType, hostKey.Path, hostKey.Generated);
        AccountServices.Migrate(app.Services);

        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();

        app.MapGet("/health", (ServerCertificateInfo cert) =>
            Results.Json(new HealthResponse("ok", cert.Sha256Base64), ContractsJsonContext.Default.HealthResponse));
        HostProofEndpoint.Map(app);
        AuthEndpoints.Map(app);
        AccountEndpoints.Map(app);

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

    [LoggerMessage(Level = LogLevel.Information, Message = "Host key {Fingerprint} ({KeyType}) from {Path} (generated on this run: {Generated})")]
    private static partial void LogHostKey(ILogger logger, string fingerprint, string keyType, string path, bool generated);
}
