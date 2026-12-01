using System.Net;
using System.Net.Http.Headers;
using SshAuth.Agent;
using SshAuth.Client.Trust;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;

namespace SshAuth.Client.Accounts;

/// <summary><c>--auth</c>: which methods a command may use (architecture D13).</summary>
internal enum AuthMethod
{
    /// <summary>Agent keys first, then the password session.</summary>
    Auto,
    Key,
    Password,
}

/// <param name="KeyFingerprint"><c>--key</c>: sign only with this agent key.</param>
internal sealed record AuthOptions(AuthMethod Method = AuthMethod.Auto, string? KeyFingerprint = null)
{
    public static AuthOptions Default { get; } = new();
}

/// <summary>A usable key from the agent.</summary>
internal sealed record AgentKey(ISshSigner Signer, string Comment)
{
    public SshPublicKey PublicKey => Signer.PublicKey;
}

/// <summary>Where signing keys come from: ssh-agent in the CLI, fixed signers in tests. Never a key file (D2).</summary>
internal interface IKeySource
{
    /// <exception cref="AgentException">The agent is missing or failed.</exception>
    Task<IReadOnlyList<AgentKey>> ListAsync(CancellationToken cancellationToken);
}

internal sealed class AgentKeySource(IAgentTransport? transport) : IKeySource
{
    public static AgentKeySource FromEnvironment() => new(AgentTransports.FromEnvironment());

    public async Task<IReadOnlyList<AgentKey>> ListAsync(CancellationToken cancellationToken)
    {
        if (transport is null)
        {
            throw new AgentUnavailableException($"no ssh-agent configured: set {AgentTransports.SshAuthSockVariable}");
        }

        var client = new AgentClient(transport);
        var identities = await client.ListIdentitiesAsync(cancellationToken);
        return [.. identities.Where(i => i.IsSupported).Select(i => new AgentKey(client.GetSigner(i), i.Comment))];
    }
}

/// <summary>Nothing this client may use authenticated; the message says what to do about it.</summary>
internal sealed class NotAuthenticatedException(string message) : Exception(message);

/// <summary>Builds the <c>Authorization: SshSig …</c> value for one request (protocol.md §3).</summary>
internal static class RequestSigner
{
    public static async Task<string> SignAsync(ISshSigner signer, string method, string authority, string rawTarget, string bodySha256, string tlsCertSha256, long ts, string nonce, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signer);
        var message = SignedRequest.BuildMessage(method, authority, rawTarget, ts, nonce, bodySha256, tlsCertSha256);
        var signature = await signer.SignSshSigAsync(SignedRequest.Namespace, message, cancellationToken: cancellationToken);
        return SignedRequest.FormatHeader(new SshSigHeader(signer.PublicKey.Fingerprint, ts, nonce, Convert.ToBase64String(signature.ToBlob())));
    }

    /// <summary>Signs <paramref name="request"/> as it will be sent: its method, authority, encoded path and query, and body.</summary>
    public static async Task SignAsync(HttpRequestMessage request, ISshSigner signer, string tlsCertSha256, TimeProvider time, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var uri = request.RequestUri ?? throw new InvalidOperationException("request has no URI");
        var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(cancellationToken);
        var header = await SignAsync(
            signer,
            request.Method.Method,
            Authority.FromUri(uri),
            uri.PathAndQuery, // what SocketsHttpHandler writes as the request target
            SignedRequest.BodySha256(body),
            tlsCertSha256,
            time.GetUtcNow().ToUnixTimeSeconds(),
            SignedRequest.NewNonce(),
            cancellationToken);
        request.Headers.Authorization = AuthenticationHeaderValue.Parse(header);
    }
}

/// <summary>
/// Authenticates each request as ssh does (architecture D13): the agent's keys in order, the one that
/// last worked for this server first, each with its own signature, moving to the next on <c>401</c>;
/// then the password session's bearer token. Once a method works it's used first for the rest of the
/// run. A <c>401</c> to a signed request means the server never ran it, so trying again is safe.
/// One command run sends its requests one at a time; the handler isn't meant for concurrent use.
/// </summary>
internal sealed class AuthHandler(IReadOnlyList<AgentKey> keys, PasswordSession? password, Func<ServerPin> pin, TimeProvider time, string authority, Action<string>? keyWorked) : DelegatingHandler
{
    private AgentKey? _working;
    private bool _keysExhausted;

    /// <summary>The key that authenticated the last signed request, if any.</summary>
    public AgentKey? WorkingKey => _working;

    /// <summary>Requests sent, including the ones refused with <c>401</c>.</summary>
    public int Attempts { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Content is not null)
        {
            await request.Content.LoadIntoBufferAsync(cancellationToken); // sent once per attempt
        }

        if (!_keysExhausted)
        {
            foreach (var key in Ordered())
            {
                HttpResponseMessage response;
                try
                {
                    response = await SendSignedAsync(request, key, cancellationToken);
                }
                catch (AgentException)
                {
                    continue; // the agent couldn't sign with it (removed, or a confirmation was refused)
                }

                if (response.StatusCode != HttpStatusCode.Unauthorized)
                {
                    if (_working != key)
                    {
                        _working = key;
                        keyWorked?.Invoke(key.PublicKey.Fingerprint);
                    }

                    return response;
                }

                response.Dispose();
            }

            _keysExhausted = true;
        }

        if (password is not null)
        {
            return await SendWithBearerAsync(request, password, cancellationToken);
        }

        throw new NotAuthenticatedException(keys.Count == 0
            ? $"Not logged in to {authority}, and there's no agent key to try. Log in with: sshpoc login <username>"
            : $"Not logged in to {authority}: the server accepted none of the {keys.Count} agent key(s) tried, and there's no password session. Log in with: sshpoc login <username>, then add a key with: sshpoc account keys add");
    }

    private IEnumerable<AgentKey> Ordered() => _working is null ? keys : [_working, .. keys.Where(k => k != _working)];

    private async Task<HttpResponseMessage> SendSignedAsync(HttpRequestMessage request, AgentKey key, CancellationToken cancellationToken)
    {
        var cert = pin().CertSha256;
        await RequestSigner.SignAsync(request, key.Signer, cert, time, cancellationToken);
        Attempts++;
        var response = await base.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized && pin().CertSha256 != cert)
        {
            // The certificate rotated (and was re-proved) under this request; sign for the new one.
            response.Dispose();
            await RequestSigner.SignAsync(request, key.Signer, pin().CertSha256, time, cancellationToken);
            Attempts++;
            response = await base.SendAsync(request, cancellationToken);
        }

        return response;
    }

    /// <summary>The bearer token, refreshed once and retried once after a <c>401</c> (protocol.md §7.4).</summary>
    private async Task<HttpResponseMessage> SendWithBearerAsync(HttpRequestMessage request, PasswordSession session, CancellationToken cancellationToken)
    {
        var token = await session.GetAccessTokenAsync(rejected: null, cancellationToken);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        Attempts++;
        var response = await base.SendAsync(request, cancellationToken);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }

        response.Dispose();
        token = await session.GetAccessTokenAsync(rejected: token, cancellationToken);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        Attempts++;
        return await base.SendAsync(request, cancellationToken);
    }
}

/// <summary>
/// The credentials one command run uses on one pinned server: which agent keys, in which order, and the
/// password session, chosen from <see cref="AuthOptions"/> (architecture D13).
/// </summary>
internal sealed class ClientAuth : IDisposable
{
    private readonly PasswordSession? _session;

    private ClientAuth(PinnedServer pinned, IReadOnlyList<AgentKey> agentKeys, IReadOnlyList<AgentKey> signingKeys, PasswordSession? session, SessionStore store, TimeProvider time)
    {
        AgentKeys = agentKeys;
        _session = session;
        var authority = pinned.Pin.Authority;
        Handler = new AuthHandler(signingKeys, session, () => pinned.Pin, time, authority, fingerprint =>
            store.Set(authority, (store.Get(authority) ?? new SessionEntry(null, null)) with { LastWorkingKey = fingerprint }));
        Http = pinned.CreateClient(Handler);
    }

    /// <summary>Every usable key the agent holds (empty if there's no agent).</summary>
    public IReadOnlyList<AgentKey> AgentKeys { get; }

    public AuthHandler Handler { get; }

    /// <summary>Authenticated requests to the pinned server.</summary>
    public HttpClient Http { get; }

    /// <exception cref="NotAuthenticatedException"><c>--key</c> names a key the agent doesn't have, or a key method has no agent.</exception>
    public static async Task<ClientAuth> CreateAsync(PinnedServer pinned, AuthOptions options, IKeySource keySource, SessionStore store, TimeProvider time, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pinned);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keySource);
        var authority = pinned.Pin.Authority;
        var useKeys = options.Method != AuthMethod.Password;
        var usePassword = options.Method != AuthMethod.Key && options.KeyFingerprint is null;

        IReadOnlyList<AgentKey> agentKeys = [];
        if (useKeys || options.KeyFingerprint is not null)
        {
            try
            {
                agentKeys = await keySource.ListAsync(cancellationToken);
            }
            catch (AgentException ex) when (options.Method == AuthMethod.Auto && options.KeyFingerprint is null)
            {
                _ = ex; // no agent: fall back to the password session, as ssh does
            }
            catch (AgentException ex)
            {
                throw new NotAuthenticatedException($"can't sign with an agent key: {ex.Message}");
            }
        }

        var entry = store.Get(authority);
        IReadOnlyList<AgentKey> signingKeys = [];
        if (options.KeyFingerprint is { } wanted)
        {
            var key = agentKeys.FirstOrDefault(k => k.PublicKey.Fingerprint == wanted)
                ?? throw new NotAuthenticatedException($"the agent has no key {wanted}; see: sshpoc keys");
            signingKeys = [key];
        }
        else if (useKeys)
        {
            // The key that last worked here goes first; the rest keep the agent's order.
            signingKeys = [.. agentKeys.OrderBy(k => k.PublicKey.Fingerprint == entry?.LastWorkingKey ? 0 : 1)];
        }

        var session = usePassword && entry is { Username: not null, RefreshToken: not null }
            ? new PasswordSession(pinned.Http, store, authority, entry, time)
            : null;
        return new ClientAuth(pinned, agentKeys, signingKeys, session, store, time);
    }

    /// <summary>
    /// Not <see cref="Handler"/>: disposing a handler disposes its inner chain, which ends in the pinned
    /// server's transport, and that belongs to the <see cref="PinnedServer"/>.
    /// </summary>
    public void Dispose()
    {
        Http.Dispose();
        _session?.Dispose();
    }
}
