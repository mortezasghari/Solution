using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SshAuth.Contracts;

namespace SshAuth.Server.Accounts;

/// <summary><c>/auth/register</c>, <c>/auth/login</c> and <c>/auth/refresh</c> (protocol.md §7.1, §7.2).</summary>
internal static partial class AuthEndpoints
{
    private const string LogCategory = "SshAuth.Server.Auth";

    public static void Map(WebApplication app)
    {
        app.MapPost("/auth/register", RegisterAsync).RequireRateLimiting(AccountServices.AuthRateLimitPolicy);
        app.MapPost("/auth/login", LoginAsync).RequireRateLimiting(AccountServices.AuthRateLimitPolicy);
        app.MapPost("/auth/refresh", RefreshAsync);
    }

    private static async Task<IResult> RegisterAsync(HttpContext context, UserManager<AppUser> users, IOptions<SshAuthServerOptions> options, CancellationToken cancellationToken)
    {
        if (!options.Value.AllowRegistration)
        {
            return Http.Problem(StatusCodes.Status403Forbidden, "Registration is disabled on this server");
        }

        var request = await Http.ReadBodyAsync(context, ContractsJsonContext.Default.RegisterRequest, cancellationToken);
        if (request is null)
        {
            return Http.MalformedBody("{ username, password }");
        }

        var user = new AppUser { UserName = UsernameRules.Normalize(request.Username) };
        IdentityResult result;
        try
        {
            result = await users.CreateAsync(user, request.Password);
        }
        catch (DbUpdateException)
        {
            return NameTaken(); // lost a race with a concurrent registration of the same name
        }

        if (result.Succeeded)
        {
            return Results.Json(new RegisterResponse(user.UserName), ContractsJsonContext.Default.RegisterResponse, statusCode: StatusCodes.Status201Created);
        }

        if (result.Errors.Any(e => e.Code == nameof(IdentityErrorDescriber.DuplicateUserName)))
        {
            return NameTaken();
        }

        var errors = result.Errors.GroupBy(e => e.Code).ToDictionary(g => g.Key, g => g.Select(e => e.Description).ToArray());
        return Http.Problem(StatusCodes.Status400BadRequest, "Invalid username or password", errors: errors);
    }

    private static IResult NameTaken() => Http.Problem(StatusCodes.Status409Conflict, "Username is taken");

    private static async Task<IResult> LoginAsync(
        HttpContext context,
        UserManager<AppUser> users,
        SignInManager<AppUser> signIn,
        DummyPasswordHash dummy,
        IOptions<SshAuthServerOptions> options,
        ILoggerFactory loggers,
        CancellationToken cancellationToken)
    {
        var logger = loggers.CreateLogger(LogCategory);
        var request = await Http.ReadBodyAsync(context, ContractsJsonContext.Default.LoginRequest, cancellationToken);
        if (request is null)
        {
            return Http.MalformedBody("{ username, password }");
        }

        var username = UsernameRules.Normalize(request.Username);
        var user = await users.FindByNameAsync(username);
        var refusal = user is null ? "unknown user"
            : !options.Value.PasswordAuthentication ? "password authentication is off server-wide"
            : !user.PasswordLoginEnabled ? "password login is disabled for the account"
            : user.PasswordHash is null ? "the account has no password"
            : await users.IsLockedOutAsync(user) ? "the account is locked out"
            : null;

        if (refusal is not null)
        {
            dummy.Verify(request.Password); // the same PBKDF2 cost as a real check (§7.2 step 3)
            LogLoginRefused(logger, username, refusal);
            return LoginFailed();
        }

        var result = await signIn.CheckPasswordSignInAsync(user!, request.Password, lockoutOnFailure: true);
        if (!result.Succeeded)
        {
            LogLoginRefused(logger, username, result.IsLockedOut ? "wrong password; the account is now locked out" : "wrong password");
            return LoginFailed();
        }

        LogLogin(logger, username);
        return TypedResults.SignIn(await signIn.CreateUserPrincipalAsync(user!), authenticationScheme: IdentityConstants.BearerScheme);
    }

    /// <summary>The one response for every login failure, so it never tells which check failed (§7.2).</summary>
    private static IResult LoginFailed() => Http.Problem(StatusCodes.Status401Unauthorized, "Login failed", "invalid username or password");

    private static async Task<IResult> RefreshAsync(
        HttpContext context,
        SignInManager<AppUser> signIn,
        IOptionsMonitor<BearerTokenOptions> bearer,
        AppDbContext db,
        TimeProvider time,
        IOptions<SshAuthServerOptions> options,
        ILoggerFactory loggers,
        CancellationToken cancellationToken)
    {
        var logger = loggers.CreateLogger(LogCategory);
        var request = await Http.ReadBodyAsync(context, ContractsJsonContext.Default.RefreshRequest, cancellationToken);
        if (request is null)
        {
            return Http.MalformedBody("{ refreshToken }");
        }

        var now = time.GetUtcNow();
        var ticket = bearer.Get(IdentityConstants.BearerScheme).RefreshTokenProtector.Unprotect(request.RefreshToken);
        if (ticket?.Properties.ExpiresUtc is not { } expires || now >= expires)
        {
            LogRefreshRefused(logger, ticket is null ? "not a refresh token" : "expired");
            return RefreshFailed();
        }

        // Single use: the primary key refuses a second redemption, even a concurrent one.
        await db.UsedRefreshTokens.Where(t => t.ExpiresAt < now).ExecuteDeleteAsync(cancellationToken);
        db.UsedRefreshTokens.Add(new UsedRefreshToken { TokenHash = Hash(request.RefreshToken), ExpiresAt = expires });
        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            LogRefreshRefused(logger, "already used");
            return RefreshFailed();
        }

        // Null when the account is gone or its security stamp changed since the token was issued (R5).
        var user = await signIn.ValidateSecurityStampAsync(ticket.Principal);
        if (user is null || !options.Value.PasswordAuthentication || !user.PasswordLoginEnabled)
        {
            LogRefreshRefused(logger, user is null ? "stale security stamp or deleted account" : "password login is off");
            return RefreshFailed();
        }

        return TypedResults.SignIn(await signIn.CreateUserPrincipalAsync(user), authenticationScheme: IdentityConstants.BearerScheme);
    }

    private static IResult RefreshFailed() => Http.Problem(StatusCodes.Status401Unauthorized, "Refresh failed", "log in again");

    private static string Hash(string token) => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    [LoggerMessage(Level = LogLevel.Information, Message = "Login refused for '{Username}': {Reason}")]
    private static partial void LogLoginRefused(ILogger logger, string username, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "Password login for '{Username}'")]
    private static partial void LogLogin(ILogger logger, string username);

    [LoggerMessage(Level = LogLevel.Information, Message = "Refresh refused: {Reason}")]
    private static partial void LogRefreshRefused(ILogger logger, string reason);
}

/// <summary><c>GET /whoami</c> and <c>GET /account</c> (§7.1).</summary>
internal static class AccountEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/whoami", (ClaimsPrincipal principal) => Results.Json(
            new WhoAmIResponse(principal.Identity!.Name!, principal.FindFirstValue(AuthClaims.Method) ?? AuthClaims.Password, principal.FindFirstValue(AuthClaims.KeyFingerprint)),
            ContractsJsonContext.Default.WhoAmIResponse)).RequireAuthorization();

        app.MapGet("/account", async (ClaimsPrincipal principal, UserManager<AppUser> users) =>
        {
            var user = await users.GetUserAsync(principal);
            if (user is null)
            {
                return Results.Unauthorized(); // deleted since the token was issued
            }

            return Results.Json(
                new AccountResponse(user.UserName!, user.PasswordLoginEnabled, user.PasswordHash is not null, []),
                ContractsJsonContext.Default.AccountResponse);
        }).RequireAuthorization();
    }
}
