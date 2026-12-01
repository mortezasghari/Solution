using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SshAuth.Contracts;

namespace SshAuth.Server.Accounts;

/// <summary>Accounts, Identity and bearer tokens (architecture D10, D11).</summary>
internal static class AccountServices
{
    public const string AuthRateLimitPolicy = "auth";

    public static void Add(WebApplicationBuilder builder, SshAuthServerOptions options)
    {
        var services = builder.Services;
        var contentRoot = builder.Environment.ContentRootPath;

        services.TryAddSingleton(TimeProvider.System);

        var connectionString = SqliteFile(builder.Configuration.GetConnectionString("Default") ?? "Data Source=config/sshpoc.db", contentRoot);
        services.AddDbContext<AppDbContext>(db => db.UseSqlite(connectionString));

        // Bearer tokens are Data Protection payloads; a persisted key ring keeps them valid across restarts.
        var keyRing = Path.GetFullPath(options.DataProtectionKeysPath, contentRoot);
        CreatePrivateDirectory(keyRing);
        services.AddDataProtection().SetApplicationName("sshpoc").PersistKeysToFileSystem(new DirectoryInfo(keyRing));

        // One policy scheme in front of both handlers (architecture D12): endpoints only say RequireAuthorization.
        services.AddAuthentication(AuthSchemes.Default)
            .AddPolicyScheme(AuthSchemes.Default, "SshSig or bearer", policy => policy.ForwardDefaultSelector = AuthSchemes.Select)
            .AddBearerToken(IdentityConstants.BearerScheme)
            .AddScheme<AuthenticationSchemeOptions, SshSigAuthenticationHandler>(AuthSchemes.SshSig, displayName: null, _ => { });
        services.AddSingleton<NonceCache>();
        services.AddOptions<BearerTokenOptions>(IdentityConstants.BearerScheme).Configure<TimeProvider>((bearer, time) =>
        {
            bearer.BearerTokenExpiration = options.AccessTokenLifetime;
            bearer.RefreshTokenExpiration = options.RefreshTokenLifetime;
            bearer.TimeProvider = time;
        });
        services.AddAuthorization();

        services.AddIdentityCore<AppUser>(identity =>
            {
                identity.User.AllowedUserNameCharacters = UsernameRules.AllowedCharacters;
                identity.User.RequireUniqueEmail = false;

                // NIST SP 800-63B: length, not character classes.
                identity.Password.RequiredLength = 12;
                identity.Password.RequiredUniqueChars = 1;
                identity.Password.RequireDigit = false;
                identity.Password.RequireLowercase = false;
                identity.Password.RequireUppercase = false;
                identity.Password.RequireNonAlphanumeric = false;

                identity.Lockout.AllowedForNewUsers = true;
                identity.Lockout.MaxFailedAccessAttempts = 5;
                identity.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(5);
            })
            .AddUserValidator<UsernameRules.Validator>()
            .AddEntityFrameworkStores<AppDbContext>()
            .AddSignInManager()
            .AddClaimsPrincipalFactory<AuthClaims.PasswordPrincipalFactory>();

        services.AddSingleton<DummyPasswordHash>();
        services.AddScoped<ISshKeyStore, EfSshKeyStore>();

        services.AddRateLimiter(limiter =>
        {
            limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limiter.OnRejected = (rejected, cancellationToken) => new ValueTask(rejected.HttpContext.Response.WriteAsJsonAsync(
                new ProblemResponse("Too many requests", StatusCodes.Status429TooManyRequests, "try again later"),
                ContractsJsonContext.Default.ProblemResponse, Http.ProblemContentType, cancellationToken));
            // Per client address: slows password guessing and mass registration from one host.
            limiter.AddPolicy(AuthRateLimitPolicy, context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? string.Empty,
                _ => new FixedWindowRateLimiterOptions { PermitLimit = options.AuthRateLimitPermits, Window = options.AuthRateLimitWindow, QueueLimit = 0 }));
        });
    }

    /// <summary>Creates or upgrades the database. Run once at startup, before requests are served.</summary>
    public static void Migrate(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.Migrate();
    }

    /// <summary>
    /// Resolves a relative SQLite file against the content root and creates it empty with mode 0600
    /// (it holds password hashes), so SQLite and its journal files never start world-readable.
    /// </summary>
    internal static string SqliteFile(string connectionString, string contentRoot)
    {
        var csb = new SqliteConnectionStringBuilder(connectionString);
        if (string.IsNullOrEmpty(csb.DataSource) || csb.DataSource == ":memory:" || csb.Mode == SqliteOpenMode.Memory)
        {
            return connectionString;
        }

        csb.DataSource = Path.GetFullPath(csb.DataSource, contentRoot);
        Directory.CreateDirectory(Path.GetDirectoryName(csb.DataSource)!);
        if (!File.Exists(csb.DataSource))
        {
            var create = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                create.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            try
            {
                using var _ = new FileStream(csb.DataSource, create);
            }
            catch (IOException) when (File.Exists(csb.DataSource))
            {
                // created concurrently
            }
        }

        return csb.ToString();
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
        }
        else
        {
            Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}

/// <summary>
/// A password hash nobody knows the password to. Logins that fail before reaching the real password
/// check (unknown user, password login off, locked out) verify against it, so they cost the same
/// PBKDF2 work and the response time doesn't tell whether an account exists (§7.2).
/// </summary>
internal sealed class DummyPasswordHash
{
    private static readonly AppUser Nobody = new();
    private readonly IPasswordHasher<AppUser> _hasher;
    private readonly string _hash;

    public DummyPasswordHash(IPasswordHasher<AppUser> hasher)
    {
        _hasher = hasher;
        _hash = hasher.HashPassword(Nobody, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
    }

    public void Verify(string password) => _hasher.VerifyHashedPassword(Nobody, _hash, password);
}
