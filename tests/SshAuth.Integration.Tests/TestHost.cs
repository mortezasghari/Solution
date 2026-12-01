using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SshAuth.Server;
using SshAuth.Server.Identity;
using SshAuth.Server.Tls;

namespace SshAuth.Integration.Tests;

/// <summary>
/// The real server on real Kestrel with TLS, in a temp config directory. Tests that need "the same
/// host:port, but a different certificate or host key" stop one instance and start another on the
/// same port, which is how a rotation or an impostor looks to a client.
/// </summary>
internal sealed class TestHost : IAsyncDisposable
{
    private readonly WebApplication _app;

    private TestHost(WebApplication app, int port, RequestLog log, LogCapture logs)
    {
        _app = app;
        Port = port;
        Log = log;
        Logs = logs;
    }

    public int Port { get; }

    public Uri BaseAddress => new($"https://127.0.0.1:{Port}/");

    /// <summary>Paths of every request this instance received.</summary>
    public RequestLog Log { get; }

    /// <summary>Everything the server logged.</summary>
    public LogCapture Logs { get; }

    public ServerHostKey HostKey => _app.Services.GetRequiredService<ServerHostKey>();

    public string CertSha256 => _app.Services.GetRequiredService<ServerCertificateInfo>().Sha256Base64;

    public IServiceProvider Services => _app.Services;

    public static async Task<TestHost> StartAsync(string certPath, string hostKeyPath, int port = 0, Action<WebApplicationBuilder>? configure = null)
    {
        // Port 0 can't be reused for a restart, so pick a free port up front.
        if (port == 0)
        {
            port = FreePort();
        }

        var log = new RequestLog();
        var logs = new LogCapture();
        var app = ServerApp.Create([], builder =>
        {
            builder.Logging.AddProvider(logs);
            builder.WebHost.UseUrls($"https://127.0.0.1:{port}");
            builder.Configuration["SshAuth:TlsCertificatePath"] = certPath;
            builder.Configuration["SshAuth:HostKeyPath"] = hostKeyPath;
            // The database and key ring live next to the certificate, so a restart with the same files keeps accounts and tokens.
            var directory = Path.GetDirectoryName(certPath)!;
            builder.Configuration["ConnectionStrings:Default"] = $"Data Source={Path.Combine(directory, "sshpoc.db")}";
            builder.Configuration["SshAuth:DataProtectionKeysPath"] = Path.Combine(directory, "dp-keys");
            builder.Services.AddSingleton<IStartupFilter>(new RecordRequests(log));
            configure?.Invoke(builder);
        });
        await app.StartAsync(TestContext.Current.CancellationToken);
        return new TestHost(app, port, log, logs);
    }

    public static int FreePort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        return ((IPEndPoint)probe.LocalEndpoint).Port;
    }

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync(TestContext.Current.CancellationToken);
        await _app.DisposeAsync();
    }

    internal sealed class RequestLog
    {
        private readonly List<string> _paths = [];

        public IReadOnlyList<string> Paths
        {
            get
            {
                lock (_paths)
                {
                    return [.. _paths];
                }
            }
        }

        public void Add(string path)
        {
            lock (_paths)
            {
                _paths.Add(path);
            }
        }
    }

    private sealed class RecordRequests(RequestLog log) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((HttpContext context, RequestDelegate nextDelegate) =>
            {
                log.Add(context.Request.Path.Value ?? string.Empty);
                return nextDelegate(context);
            });
            next(app);
        };
    }
}

/// <summary>A temp directory with the usual server file names.</summary>
internal sealed class TempConfig : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("sshpoc-it-").FullName;

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public string Cert(string name = "tls.pfx") => File(name);

    public string HostKey(string name = "ssh_host_ed25519_key") => File(name);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools(); // pooled connections keep the database open, which blocks deletion on Windows
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}
