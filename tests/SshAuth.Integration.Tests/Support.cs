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
