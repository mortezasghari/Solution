using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;
using SshAuth.Server.Identity;
using SshAuth.Server.Tls;

namespace SshAuth.Server.Accounts;

/// <summary><c>GET /whoami</c>, <c>GET /account</c> and the account's SSH keys (protocol.md §7.1, §8). Either method may call them.</summary>
internal static partial class AccountEndpoints
{
    private const string LogCategory = "SshAuth.Server.Keys";

    public static void Map(WebApplication app)
    {
        app.MapGet("/whoami", (ClaimsPrincipal principal) => Results.Json(
            new WhoAmIResponse(principal.Identity!.Name!, principal.FindFirstValue(AuthClaims.Method) ?? AuthClaims.Password, principal.FindFirstValue(AuthClaims.KeyFingerprint)),
            ContractsJsonContext.Default.WhoAmIResponse)).RequireAuthorization();

        app.MapGet("/account", GetAccountAsync).RequireAuthorization();
        app.MapPost("/account/keys", AddKeyAsync).RequireAuthorization();
        app.MapDelete("/account/keys/{fingerprint}", RemoveKeyAsync).RequireAuthorization();
    }

    private static async Task<IResult> GetAccountAsync(ClaimsPrincipal principal, UserManager<AppUser> users, ISshKeyStore keys, CancellationToken cancellationToken)
    {
        var user = await users.GetUserAsync(principal);
        if (user is null)
        {
            return Results.Unauthorized(); // deleted since the token was issued
        }

        var list = await keys.ListAsync(user.Id, cancellationToken);
        return Results.Json(
            new AccountResponse(user.Id, user.UserName!, user.PasswordLoginEnabled, user.PasswordHash is not null, [.. list.Select(ToContract)]),
            ContractsJsonContext.Default.AccountResponse);
    }

    /// <summary>
    /// Adds a key after checking the proof of possession (§8): the new key signed this account's id, this
    /// server's authority and certificate, a fresh timestamp and an unused nonce. Every proof failure gets
    /// the same <c>400</c>; the reason is logged.
    /// </summary>
    private static async Task<IResult> AddKeyAsync(
        HttpContext context,
        ClaimsPrincipal principal,
        UserManager<AppUser> users,
        ISshKeyStore keys,
        NonceCache nonces,
        AuthorityPolicy authorities,
        ServerCertificateInfo certificate,
        IOptions<SshAuthServerOptions> options,
        TimeProvider time,
        ILoggerFactory loggers,
        CancellationToken cancellationToken)
    {
        var logger = loggers.CreateLogger(LogCategory);
        var user = await users.GetUserAsync(principal);
        if (user is null)
        {
            return Results.Unauthorized();
        }

        var request = await Http.ReadBodyAsync(context, ContractsJsonContext.Default.AddKeyRequest, cancellationToken);
        if (request is null)
        {
            return Http.MalformedBody("{ publicKey, comment, ts, nonce, proof }");
        }

        var comment = request.Comment.Trim();
        if (comment.Length > AppDbContext.MaxCommentLength || comment.Any(char.IsControl))
        {
            return Http.Problem(StatusCodes.Status400BadRequest, "Invalid comment", $"at most {AppDbContext.MaxCommentLength} characters, no control characters");
        }

        if (!SshPublicKey.TryParseText(request.PublicKey, out var key, out _))
        {
            return Http.Problem(StatusCodes.Status400BadRequest, "Invalid public key", "expected '<type> <base64>' for an ed25519, ecdsa-sha2-nistp256/384/521 or ssh-rsa key");
        }

        var refusal = CheckProof(request, key!, user.Id, context, nonces, authorities, certificate, options.Value.ClockSkew, time);
        if (refusal is not null)
        {
            LogKeyRefused(logger, user.UserName!, key!.Fingerprint, refusal);
            return Http.Problem(StatusCodes.Status400BadRequest, "Invalid proof of possession", "sign the sshpoc-enroll-v1 message for this account, server and certificate with the new key");
        }

        if (key is RsaPublicKey { KeySizeBits: < KeyEnrollment.MinimumRsaBits })
        {
            var weak = $"RSA key of {key.KeySizeBits} bits";
            LogKeyRefused(logger, user.UserName!, key.Fingerprint, weak);
            return Http.Problem(StatusCodes.Status400BadRequest, "Key too weak", $"RSA keys must have at least {KeyEnrollment.MinimumRsaBits} bits");
        }

        var (result, added) = await keys.AddAsync(user.Id, key!, comment, cancellationToken);
        if (result == AddSshKeyResult.FingerprintTaken)
        {
            LogKeyRefused(logger, user.UserName!, key!.Fingerprint, "the key is already on an account");
            return Http.Problem(StatusCodes.Status409Conflict, "Key is already in use", "a key can belong to only one account");
        }

        LogKeyAdded(logger, user.UserName!, key!.Fingerprint);
        return Results.Json(ToContract(added!), ContractsJsonContext.Default.AccountKey, statusCode: StatusCodes.Status201Created);
    }

    /// <summary>§8 server checks 2 and 3. Null when the proof holds, otherwise the reason (for the log only).</summary>
    private static string? CheckProof(
        AddKeyRequest request,
        SshPublicKey key,
        string accountId,
        HttpContext context,
        NonceCache nonces,
        AuthorityPolicy authorities,
        ServerCertificateInfo certificate,
        TimeSpan skew,
        TimeProvider time)
    {
        var now = time.GetUtcNow();
        if (Math.Abs(now.ToUnixTimeSeconds() - request.Ts) > (long)skew.TotalSeconds)
        {
            return $"stale timestamp {request.Ts} (server time {now.ToUnixTimeSeconds()})";
        }

        if (!SignedRequest.IsValidNonce(request.Nonce))
        {
            return "malformed nonce";
        }

        if (!Authority.TryParseHostHeader(context.Request.Host.Value, out var authority) || !authorities.IsAllowed(authority))
        {
            return $"host '{context.Request.Host.Value}' is not an authority this server serves";
        }

        byte[] proof;
        try
        {
            proof = Convert.FromBase64String(request.Proof);
        }
        catch (FormatException)
        {
            return "proof is not base64";
        }

        // Recorded before the signature check, as for signed requests (§3.3 step 4).
        if (!nonces.TryAdd("enroll:" + request.Nonce, now + (2 * skew)))
        {
            return $"replayed nonce {request.Nonce}";
        }

        var message = KeyEnrollment.BuildMessage(authority, accountId, key.ToText(), request.Ts, request.Nonce, certificate.Sha256Base64);
        var verification = SshSig.Verify(proof, message, KeyEnrollment.Namespace, key);
        return verification.IsValid ? null : $"proof check failed ({verification})";
    }

    private static async Task<IResult> RemoveKeyAsync(string fingerprint, ClaimsPrincipal principal, UserManager<AppUser> users, ISshKeyStore keys, ILoggerFactory loggers, CancellationToken cancellationToken)
    {
        var userId = users.GetUserId(principal);
        if (userId is null)
        {
            return Results.Unauthorized();
        }

        // Fingerprints contain '/', which a client sends as %2F; the router leaves that one escape in place.
        var decoded = Uri.UnescapeDataString(fingerprint);
        if (!await keys.RemoveAsync(userId, decoded, cancellationToken))
        {
            return Http.Problem(StatusCodes.Status404NotFound, "No such key on this account", decoded);
        }

        var logger = loggers.CreateLogger(LogCategory);
        var username = principal.Identity!.Name!;
        LogKeyRemoved(logger, username, decoded);
        return Results.NoContent();
    }

    private static AccountKey ToContract(SshKey key) => new(key.Fingerprint, key.KeyType, key.Comment, key.CreatedAt, key.LastUsedAt);

    [LoggerMessage(Level = LogLevel.Information, Message = "Key {Fingerprint} refused for '{Username}': {Reason}")]
    private static partial void LogKeyRefused(ILogger logger, string username, string fingerprint, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "Key {Fingerprint} added to '{Username}'")]
    private static partial void LogKeyAdded(ILogger logger, string username, string fingerprint);

    [LoggerMessage(Level = LogLevel.Information, Message = "Key {Fingerprint} removed from '{Username}'")]
    private static partial void LogKeyRemoved(ILogger logger, string username, string fingerprint);
}
