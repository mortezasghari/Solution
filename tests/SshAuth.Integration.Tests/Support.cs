using System.Net.Http.Json;
using SshAuth.Client.Trust;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;

namespace SshAuth.Integration.Tests;

/// <summary>A trust-on-first-use prompt that answers as told and counts how often it was asked.</summary>
internal sealed class RecordingPrompt(bool answer) : IHostKeyPrompt
{
    public int Calls { get; private set; }

    public SshPublicKey? LastKey { get; private set; }

    public Task<bool> ConfirmNewHostAsync(string authority, SshPublicKey hostKey, CancellationToken cancellationToken)
    {
        Calls++;
        LastKey = hostKey;
        return Task.FromResult(answer);
    }
}

/// <summary>An HTTP client that accepts any certificate and records the hash of the last one it saw.</summary>
internal sealed class RecordingClient : IDisposable
{
    private readonly HttpClient _http;

    public RecordingClient(Uri baseAddress)
    {
#pragma warning disable CA5359 // tests inspect the certificate themselves instead of trusting it
        var handler = new SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = (_, cert, _, _) => { SeenCertSha256 = TlsCertificateHash.Compute(cert!.GetRawCertData()); return true; } },
        };
#pragma warning restore CA5359
        _http = new HttpClient(handler) { BaseAddress = baseAddress };
    }

    public string? SeenCertSha256 { get; private set; }

    public HttpClient Http => _http;

    public async Task<HostProofResponse> ProveAsync(string challenge)
    {
        using var response = await _http.PostAsync(
            HostProof.Path.TrimStart('/'),
            JsonContent.Create(new HostProofRequest(challenge), ContractsJsonContext.Default.HostProofRequest),
            TestContext.Current.CancellationToken);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync(ContractsJsonContext.Default.HostProofResponse, TestContext.Current.CancellationToken))!;
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>A clock tests move by hand. Starts at the real time, so Data Protection keys made now are valid.</summary>
internal sealed class ManualClock : TimeProvider
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}

/// <summary>Raw calls to the account endpoints (§7.1) over TLS, without the client's pinning or session logic.</summary>
internal sealed class AccountApi(Uri baseAddress) : IDisposable
{
    public const string Password = "correct horse battery";

    private readonly RecordingClient _client = new(baseAddress);

    public HttpClient Http => _client.Http;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public Task<HttpResponseMessage> RegisterAsync(string username, string password = Password) =>
        Http.PostAsJsonAsync("auth/register", new RegisterRequest(username, password), ContractsJsonContext.Default.RegisterRequest, Ct);

    public Task<HttpResponseMessage> LoginAsync(string username, string password = Password) =>
        Http.PostAsJsonAsync("auth/login", new LoginRequest(username, password), ContractsJsonContext.Default.LoginRequest, Ct);

    public Task<HttpResponseMessage> RefreshAsync(string refreshToken) =>
        Http.PostAsJsonAsync("auth/refresh", new RefreshRequest(refreshToken), ContractsJsonContext.Default.RefreshRequest, Ct);

    public Task<HttpResponseMessage> PostRawAsync(string path, string body, string contentType = "application/json") =>
        Http.PostAsync(path, new StringContent(body, System.Text.Encoding.UTF8, contentType), Ct);

    public Task<HttpResponseMessage> GetAsync(string path, string? accessToken)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (accessToken is not null)
        {
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        }

        return Http.SendAsync(request, Ct);
    }

    /// <summary>Registers (if needed) and logs in, returning the tokens.</summary>
    public async Task<AccessTokenResponse> SignUpAsync(string username = "alice", string password = Password)
    {
        using (var register = await RegisterAsync(username, password))
        {
            Assert.True(register.StatusCode == System.Net.HttpStatusCode.Created, await register.Content.ReadAsStringAsync(Ct));
        }

        return await LoginOkAsync(username, password);
    }

    public async Task<AccessTokenResponse> LoginOkAsync(string username = "alice", string password = Password)
    {
        using var login = await LoginAsync(username, password);
        Assert.True(login.StatusCode == System.Net.HttpStatusCode.OK, await login.Content.ReadAsStringAsync(Ct));
        return (await login.Content.ReadFromJsonAsync(ContractsJsonContext.Default.AccessTokenResponse, Ct))!;
    }

    public static async Task<T> ReadAsync<T>(HttpResponseMessage response, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type) =>
        (await response.Content.ReadFromJsonAsync(type, Ct))!;

    public void Dispose() => _client.Dispose();
}

/// <summary>Hands out fixed passwords and counts how often one was asked for.</summary>
internal sealed class FixedPasswords(bool interactive, params string[] passwords) : SshAuth.Client.Accounts.IPasswordReader
{
    private int _next;

    public bool Interactive => interactive;

    public int Calls { get; private set; }

    public Task<string?> ReadAsync(string prompt, CancellationToken cancellationToken)
    {
        Calls++;
        return Task.FromResult(_next < passwords.Length ? passwords[_next++] : null);
    }
}
