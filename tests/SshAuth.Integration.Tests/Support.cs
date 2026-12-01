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

/// <summary>Signers for tests. The client never loads key files (D2); tests may, to stand in for the agent.</summary>
internal static class TestSigners
{
    public static SshAuth.KeyFile.FileKeySigner Ed25519(string comment = "test") =>
        SshAuth.KeyFile.FileKeySigner.Parse(SshAuth.KeyFile.OpenSshKeyWriter.GenerateEd25519(comment).PrivateKeyFile);

    /// <summary>A key from tests/vectors (made by ssh-keygen): ecdsa-p256, rsa-2048, …</summary>
    public static SshAuth.KeyFile.FileKeySigner Vector(string name) =>
        SshAuth.KeyFile.FileKeySigner.Parse(File.ReadAllText(Path.Combine(RepoRoot, "tests", "vectors", "data", "keys", name)), name);

    private static string RepoRoot { get; } = FindRoot();

    private static string FindRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Solution.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("Solution.slnx not found");
    }
}

/// <summary>An RSA key of any size, to test the server's size floor (OpenSSH won't make one below 1024 bits).</summary>
internal sealed class RsaTestSigner(int bits) : SshAuth.Agent.ISshSigner, IDisposable
{
    private readonly System.Security.Cryptography.RSA _rsa = System.Security.Cryptography.RSA.Create(bits);

    public SshPublicKey PublicKey => RsaPublicKey.FromParameters(_rsa.ExportParameters(includePrivateParameters: false));

    public ValueTask<SshSignature> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(new SshSignature(SshKeyTypes.RsaSha512, _rsa.SignData(data.Span, System.Security.Cryptography.HashAlgorithmName.SHA512, System.Security.Cryptography.RSASignaturePadding.Pkcs1)));

    public void Dispose() => _rsa.Dispose();
}

/// <summary>Stands in for ssh-agent: these signers, in this order, with comments key-0, key-1, …</summary>
internal sealed class FixedKeys(params SshAuth.Agent.ISshSigner[] signers) : SshAuth.Client.Accounts.IKeySource
{
    public int Lists { get; private set; }

    public Task<IReadOnlyList<SshAuth.Client.Accounts.AgentKey>> ListAsync(CancellationToken cancellationToken)
    {
        Lists++;
        return Task.FromResult<IReadOnlyList<SshAuth.Client.Accounts.AgentKey>>([.. signers.Select((s, i) => new SshAuth.Client.Accounts.AgentKey(s, $"key-{i}"))]);
    }
}

/// <summary>Every log line the server writes, by category, so tests can check the reason behind a bare 401.</summary>
internal sealed class LogCapture : Microsoft.Extensions.Logging.ILoggerProvider
{
    private readonly System.Collections.Concurrent.ConcurrentQueue<(string Category, string Message)> _lines = new();

    public IReadOnlyList<(string Category, string Message)> Lines => [.. _lines];

    public bool Contains(string text) => _lines.Any(l => l.Message.Contains(text, StringComparison.Ordinal));

    public Microsoft.Extensions.Logging.ILogger CreateLogger(string categoryName) => new Logger(categoryName, _lines);

    public void Dispose()
    {
    }

    private sealed class Logger(string category, System.Collections.Concurrent.ConcurrentQueue<(string, string)> lines) : Microsoft.Extensions.Logging.ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            lines.Enqueue((category, formatter(state, exception)));
    }
}

/// <summary>Signed requests (§3) and key proofs (§8) built field by field, so each can be made wrong on purpose.</summary>
internal static class Signed
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <param name="signedBody">The body the signature covers, when it should differ from the one sent.</param>
    /// <param name="tamper">Changes the request after it was signed.</param>
    public static async Task<HttpResponseMessage> SendAsync(
        HttpClient http,
        SshAuth.Agent.ISshSigner key,
        string certSha256,
        HttpMethod method,
        string path,
        string? body = null,
        long? ts = null,
        string? nonce = null,
        string? authority = null,
        string? target = null,
        string? signedBody = null,
        Action<HttpRequestMessage>? tamper = null)
    {
        var header = await HeaderAsync(http, key, certSha256, method, path, body, ts, nonce, authority, target, signedBody);
        using var request = Request(http, method, path, body, header);
        tamper?.Invoke(request);
        return await http.SendAsync(request, Ct);
    }

    public static async Task<string> HeaderAsync(
        HttpClient http,
        SshAuth.Agent.ISshSigner key,
        string certSha256,
        HttpMethod method,
        string path,
        string? body = null,
        long? ts = null,
        string? nonce = null,
        string? authority = null,
        string? target = null,
        string? signedBody = null)
    {
        var uri = new Uri(http.BaseAddress!, path);
        return await SshAuth.Client.Accounts.RequestSigner.SignAsync(
            key,
            method.Method,
            authority ?? Authority.FromUri(uri),
            target ?? uri.PathAndQuery,
            SignedRequest.BodySha256(System.Text.Encoding.UTF8.GetBytes(signedBody ?? body ?? string.Empty)),
            certSha256,
            ts ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            nonce ?? SignedRequest.NewNonce(),
            Ct);
    }

    public static HttpRequestMessage Request(HttpClient http, HttpMethod method, string path, string? body, string? authorization)
    {
        var request = new HttpRequestMessage(method, new Uri(http.BaseAddress!, path));
        if (body is not null)
        {
            request.Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        }

        if (authorization is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", authorization);
        }

        return request;
    }

    /// <summary>A §8 proof for <paramref name="key"/>, with any field overridden.</summary>
    public static async Task<AddKeyRequest> ProofAsync(
        SshAuth.Agent.ISshSigner key,
        string authority,
        string accountId,
        string certSha256,
        long? ts = null,
        string? nonce = null,
        string comment = "test",
        SshPublicKey? claimed = null,
        string ns = KeyEnrollment.Namespace)
    {
        var publicKey = (claimed ?? key.PublicKey).ToText();
        var at = ts ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var n = nonce ?? SignedRequest.NewNonce();
        var message = KeyEnrollment.BuildMessage(authority, accountId, publicKey, at, n, certSha256);
        var proof = await SshAuth.Agent.SshSigSigner.SignSshSigAsync(key, ns, message, cancellationToken: Ct);
        return new AddKeyRequest(publicKey, comment, at, n, Convert.ToBase64String(proof.ToBlob()));
    }

    public static Task<HttpResponseMessage> PostKeyAsync(HttpClient http, string accessToken, AddKeyRequest request)
    {
        var message = new HttpRequestMessage(HttpMethod.Post, "account/keys")
        {
            Content = JsonContent.Create(request, ContractsJsonContext.Default.AddKeyRequest),
        };
        message.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        return http.SendAsync(message, Ct);
    }
}
