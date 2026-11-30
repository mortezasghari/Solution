using SshAuth.Core.Protocol;

namespace SshAuth.Client.Trust;

/// <summary>
/// An <see cref="HttpClient"/> for one server that accepts exactly one TLS certificate: the one the
/// host key proved (roadmap 3.5). Chain and name errors are irrelevant, so the self-signed server
/// certificate works without any OS trust store changes. If the server presents another certificate
/// (rotation), the request is held back, the host proof runs again, and the request continues only if
/// the same pinned host key vouches for the new certificate. Nothing is sent over an unproven connection.
/// </summary>
internal sealed class PinnedServer : IDisposable
{
    private readonly Uri _server;
    private readonly KnownHostsStore _knownHosts;
    private readonly SocketsHttpHandler _transport;
    private readonly SemaphoreSlim _reprove = new(1, 1);
    private ServerPin _pin;
    private int _rejectedCount; // certificates refused by the pin; tells a pin refusal apart from other failures
    private int _generation;    // bumped on every successful re-proof

    private PinnedServer(Uri server, KnownHostsStore knownHosts, ServerPin pin)
    {
        _server = server;
        _knownHosts = knownHosts;
        _pin = pin;
        _transport = new SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate is not null && Accept(TlsCertificateHash.Compute(certificate.GetRawCertData())) },
        };
        Http = new HttpClient(new ReproveHandler(this) { InnerHandler = _transport }) { BaseAddress = server };
    }

    /// <summary>Requests with no credentials (the host proof's own client is separate).</summary>
    public HttpClient Http { get; }

    /// <summary>
    /// A client whose requests pass through <paramref name="outer"/> (for example one that adds
    /// credentials) and then over the pinned connection. The handlers share this instance's transport,
    /// which <see cref="Dispose"/> releases, so the returned client must not outlive it.
    /// </summary>
    public HttpClient CreateClient(DelegatingHandler outer)
    {
        ArgumentNullException.ThrowIfNull(outer);
        outer.InnerHandler = new ReproveHandler(this) { InnerHandler = _transport };
        return new HttpClient(outer, disposeHandler: false) { BaseAddress = _server };
    }

    public ServerPin Pin => Volatile.Read(ref _pin);

    /// <summary>How many times the host proof ran again after a certificate change.</summary>
    public int ReproveCount { get; private set; }

    public static async Task<PinnedServer> ConnectAsync(Uri server, KnownHostsStore knownHosts, IHostKeyPrompt prompt, CancellationToken cancellationToken)
    {
        var pin = await HostVerifier.ProveAsync(server, knownHosts, prompt, cancellationToken);
        return new PinnedServer(server, knownHosts, pin);
    }

    private bool Accept(string certSha256)
    {
        if (certSha256 == Pin.CertSha256)
        {
            return true;
        }

        Interlocked.Increment(ref _rejectedCount);
        return false;
    }

    private async Task ReproveAsync(int generationSeen, CancellationToken cancellationToken)
    {
        await _reprove.WaitAsync(cancellationToken);
        try
        {
            if (Volatile.Read(ref _generation) != generationSeen)
            {
                return; // another request already re-proved while we waited
            }

            var previous = Pin;
            // The host is known by now: a key change is a mismatch, and an unknown host can't happen
            // unless known_hosts was edited, in which case we refuse rather than prompt mid-session.
            var pin = await HostVerifier.ProveAsync(_server, _knownHosts, RefuseNewHosts.Instance, cancellationToken);
            if (pin.HostKey != previous.HostKey)
            {
                throw new HostVerificationException($"{pin.Authority} re-proved with a different host key than this session pinned");
            }

            Volatile.Write(ref _pin, pin);
            Interlocked.Increment(ref _generation);
            ReproveCount++;
        }
        finally
        {
            _reprove.Release();
        }
    }

    public void Dispose()
    {
        Http.Dispose();
        _transport.Dispose();
        _reprove.Dispose();
    }

    private sealed class ReproveHandler(PinnedServer owner) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var generation = Volatile.Read(ref owner._generation);
            var rejectedBefore = Volatile.Read(ref owner._rejectedCount);
            try
            {
                return await base.SendAsync(request, cancellationToken);
            }
            catch (HttpRequestException) when (Volatile.Read(ref owner._rejectedCount) != rejectedBefore)
            {
                // Our pin refused the certificate during the TLS handshake, before any of the request
                // was sent, so retrying once after a successful re-proof is safe.
                await owner.ReproveAsync(generation, cancellationToken);
                return await base.SendAsync(request, cancellationToken);
            }
        }
    }

    private sealed class RefuseNewHosts : IHostKeyPrompt
    {
        public static readonly RefuseNewHosts Instance = new();

        public Task<bool> ConfirmNewHostAsync(string authority, Core.Ssh.SshPublicKey hostKey, CancellationToken cancellationToken) => Task.FromResult(false);
    }
}
