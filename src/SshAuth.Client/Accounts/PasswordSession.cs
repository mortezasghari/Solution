using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using SshAuth.Contracts;

namespace SshAuth.Client.Accounts;

/// <summary>The refresh token was refused: expired, already used, or revoked by a password change.</summary>
internal sealed class SessionExpiredException(string message) : Exception(message);

/// <summary>
/// A password session on one server (protocol.md §7.4). Holds the access token in memory, gets a new
/// one with the refresh token when there is none, it is about to expire, or the server refused it,
/// and saves every new refresh token, since the server accepts each one only once.
/// </summary>
internal sealed class PasswordSession : IDisposable
{
    /// <summary>Refresh a little early, so a token doesn't expire between the check and its arrival.</summary>
    private static readonly TimeSpan ExpiryMargin = TimeSpan.FromSeconds(30);

    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly HttpClient _pinned;
    private readonly SessionStore _store;
    private readonly string _authority;
    private readonly TimeProvider _time;
    private readonly string _username;
    private string _refreshToken;
    private string? _accessToken;
    private DateTimeOffset _expiresAt;

    public PasswordSession(HttpClient pinned, SessionStore store, string authority, SessionEntry entry, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!entry.HasPasswordSession)
        {
            throw new ArgumentException("the entry has no password session", nameof(entry));
        }

        _pinned = pinned;
        _store = store;
        _authority = authority;
        _time = time;
        _username = entry.Username!;
        _refreshToken = entry.RefreshToken!;
    }

    public string Username => _username;

    /// <summary>How many refreshes this session made.</summary>
    public int RefreshCount { get; private set; }

    /// <param name="rejected">
    /// An access token the server just refused. A different one is returned: the current one if another
    /// request already refreshed, otherwise a fresh one.
    /// </param>
    public async Task<string> GetAccessTokenAsync(string? rejected, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            if (_accessToken is not null && _accessToken != rejected && _time.GetUtcNow() < _expiresAt - ExpiryMargin)
            {
                return _accessToken;
            }

            return await RefreshAsync(cancellationToken);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<string> RefreshAsync(CancellationToken cancellationToken)
    {
        using var response = await _pinned.PostAsJsonAsync("auth/refresh", new RefreshRequest(_refreshToken), ContractsJsonContext.Default.RefreshRequest, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            throw new SessionExpiredException($"the session for {_username} on {_authority} has expired or was revoked; log in again with: sshpoc login {_username}");
        }

        response.EnsureSuccessStatusCode();
        var tokens = await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.AccessTokenResponse, cancellationToken)
            ?? throw new HttpRequestException("empty refresh response");

        // The old refresh token is spent now; save the new one before anything else can fail. The entry is
        // re-read so a LastWorkingKey written meanwhile survives.
        _refreshToken = tokens.RefreshToken;
        _store.Set(_authority, (_store.Get(_authority) ?? new SessionEntry(null, null)) with { Username = _username, RefreshToken = _refreshToken });
        _accessToken = tokens.AccessToken;
        _expiresAt = _time.GetUtcNow() + TimeSpan.FromSeconds(tokens.ExpiresIn);
        RefreshCount++;
        return _accessToken;
    }

    public void Dispose() => _lock.Dispose();
}

/// <summary>
/// Adds <c>Authorization: Bearer</c> to every request. If the server answers <c>401</c> (the token
/// expired early, or the clocks disagree), it refreshes once and sends the request again.
/// </summary>
internal sealed class BearerHandler(PasswordSession session) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var token = await session.GetAccessTokenAsync(rejected: null, cancellationToken);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var response = await base.SendAsync(request, cancellationToken);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }

        response.Dispose();
        token = await session.GetAccessTokenAsync(rejected: token, cancellationToken);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await base.SendAsync(request, cancellationToken);
    }
}
