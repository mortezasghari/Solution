using System.Buffers;
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;
using SshAuth.Server.Identity;
using SshAuth.Server.Tls;

namespace SshAuth.Server.Accounts;

/// <summary>
/// Nonces seen in signed requests and key proofs (§3.3 step 4). <see cref="TryAdd"/> is insert-if-absent,
/// so of two concurrent requests with the same nonce exactly one gets in. Entries are dropped once their
/// timestamp window has passed, after which a replay is refused by the timestamp check instead.
/// </summary>
public sealed class NonceCache(TimeProvider time)
{
    private static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(30);
    private readonly ConcurrentDictionary<string, long> _expiries = new(StringComparer.Ordinal);
    private long _nextSweepTicks;

    public int Count => _expiries.Count;

    /// <returns>True if the nonce was unseen (and is now recorded), false if it's a replay.</returns>
    public bool TryAdd(string nonce, DateTimeOffset expiresAt)
    {
        var now = time.GetUtcNow().UtcTicks;
        Sweep(now);
        while (true)
        {
            if (_expiries.TryAdd(nonce, expiresAt.UtcTicks))
            {
                return true;
            }

            if (!_expiries.TryGetValue(nonce, out var existing))
            {
                continue; // swept between the two calls
            }

            if (existing > now)
            {
                return false;
            }

            if (_expiries.TryUpdate(nonce, expiresAt.UtcTicks, existing))
            {
                return true; // the old entry had expired
            }
        }
    }

    private void Sweep(long now)
    {
        var due = Interlocked.Read(ref _nextSweepTicks);
        if (now < due || Interlocked.CompareExchange(ref _nextSweepTicks, now + SweepInterval.Ticks, due) != due)
        {
            return;
        }

        foreach (var (nonce, expires) in _expiries)
        {
            if (expires <= now)
            {
                _expiries.TryRemove(new KeyValuePair<string, long>(nonce, expires));
            }
        }
    }
}

/// <summary>Authentication scheme names (architecture D12).</summary>
public static class AuthSchemes
{
    /// <summary>The policy scheme every endpoint uses; it forwards by the <c>Authorization</c> prefix.</summary>
    public const string Default = "Default";

    public const string SshSig = SignedRequest.Scheme;

    /// <summary><c>SshSig …</c> goes to the SshSig handler; anything else, including no header, to the bearer handler.</summary>
    public static string Select(HttpContext context) =>
        SignedRequest.HasScheme(context.Request.Headers.Authorization.ToString())
            ? SshSig
            : Microsoft.AspNetCore.Identity.IdentityConstants.BearerScheme;
}

/// <summary>
/// Authenticates a request signed with one of an account's SSH keys (protocol.md §3.3). Every failure is
/// the same bare <c>401</c> with <c>WWW-Authenticate: SshSig</c>; the reason goes to the server log only
/// (the base class logs the failure message). A body over the signing limit is <c>413</c> instead.
/// </summary>
internal sealed class SshSigAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    ISshKeyStore keys,
    NonceCache nonces,
    AuthorityPolicy authorities,
    ServerCertificateInfo certificate,
    IOptions<SshAuthServerOptions> server,
    TimeProvider time)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    private static readonly object BodyTooLarge = new();

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var authorization = Request.Headers.Authorization;
        if (!SignedRequest.HasScheme(authorization.ToString()))
        {
            return AuthenticateResult.NoResult();
        }

        // 1. The header.
        byte[] signature;
        if (authorization.Count != 1 || !SignedRequest.TryParseHeader(authorization[0], out var header) || !SignedRequest.IsValidNonce(header.Nonce) || !TryBase64(header.Sig, out signature))
        {
            return AuthenticateResult.Fail("malformed SshSig header");
        }

        // 2. The key, by its fingerprint.
        var key = await keys.FindAsync(header.KeyId, Context.RequestAborted);
        if (key is null)
        {
            return AuthenticateResult.Fail($"unknown key {header.KeyId}");
        }

        // 3. The timestamp window.
        var skew = server.Value.ClockSkew;
        var now = time.GetUtcNow();
        if (Math.Abs(now.ToUnixTimeSeconds() - header.Ts) > (long)skew.TotalSeconds)
        {
            return AuthenticateResult.Fail($"stale timestamp {header.Ts} (server time {now.ToUnixTimeSeconds()}, allowed skew {skew}) for key {key.PublicKey.Fingerprint}");
        }

        // 4. The nonce, recorded before the signature is checked so two concurrent replays can't both pass.
        if (!nonces.TryAdd("request:" + header.Nonce, now + (2 * skew)))
        {
            return AuthenticateResult.Fail($"replayed nonce {header.Nonce} for key {key.PublicKey.Fingerprint}");
        }

        // 5. The body.
        var bodySha256 = await HashBodyAsync(server.Value.MaxBodyBytesForSigning);
        if (bodySha256 is null)
        {
            Context.Items[BodyTooLarge] = true;
            return AuthenticateResult.Fail($"body larger than MaxBodyBytesForSigning ({server.Value.MaxBodyBytesForSigning} bytes)");
        }

        // 6. The canonical request, rebuilt from what arrived, and the signature over it.
        if (!Authority.TryParseHostHeader(Request.Host.Value, out var authority) || !authorities.IsAllowed(authority))
        {
            return AuthenticateResult.Fail($"host '{Request.Host.Value}' is not an authority this server serves");
        }

        var rawTarget = Context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(rawTarget) || rawTarget.AsSpan().ContainsAny('\r', '\n'))
        {
            return AuthenticateResult.Fail("no usable raw request target");
        }

        var message = SignedRequest.BuildMessage(Request.Method, authority, rawTarget, header.Ts, header.Nonce, bodySha256, certificate.Sha256Base64);
        var verification = SshSig.Verify(signature, message, SignedRequest.Namespace, key.PublicKey);
        if (!verification.IsValid)
        {
            return AuthenticateResult.Fail($"signature check failed ({verification}) for key {key.PublicKey.Fingerprint}, {Request.Method} {authority}{rawTarget}");
        }

        await keys.TouchAsync(key, Context.RequestAborted);

        // 7. The same claims as a password session (architecture D12).
        var identity = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, key.UserId),
                new Claim(ClaimTypes.Name, key.UserName),
                new Claim(AuthClaims.Method, AuthClaims.SshKey),
                new Claim(AuthClaims.KeyFingerprint, key.PublicKey.Fingerprint),
            ],
            Scheme.Name,
            ClaimTypes.Name,
            ClaimTypes.Role);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (Context.Items.ContainsKey(BodyTooLarge))
        {
            Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return Task.CompletedTask;
        }

        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers.WWWAuthenticate = SignedRequest.Scheme;
        return Task.CompletedTask;
    }

    /// <summary>SHA-256 of the body, which stays readable for the endpoint; null if it's over <paramref name="limit"/> bytes.</summary>
    private async Task<string?> HashBodyAsync(long limit)
    {
        if (Request.ContentLength > limit)
        {
            return null;
        }

        Request.EnableBuffering();
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            long total = 0;
            int read;
            while ((read = await Request.Body.ReadAsync(buffer, Context.RequestAborted)) > 0)
            {
                total += read;
                if (total > limit)
                {
                    return null;
                }

                hash.AppendData(buffer, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        Request.Body.Position = 0;
        return Convert.ToBase64String(hash.GetHashAndReset()).TrimEnd('=');
    }

    private static bool TryBase64(string text, out byte[] bytes)
    {
        try
        {
            bytes = Convert.FromBase64String(text);
            return bytes.Length > 0;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }
}
