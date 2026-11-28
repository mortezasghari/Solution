using System.Text;
using SshAuth.Core.Ssh;

namespace SshAuth.Agent;

/// <summary>
/// One key held by the agent. Keys this project can't use (certificates, FIDO keys, DSA) are still
/// listed, with <see cref="PublicKey"/> null and <see cref="UnsupportedReason"/> set.
/// </summary>
public sealed class AgentIdentity
{
    private readonly byte[] _blob;

    internal AgentIdentity(byte[] blob, string comment)
    {
        _blob = blob;
        Comment = comment;
        try
        {
            KeyType = new SshReader(blob).ReadUtf8();
        }
        catch (SshFormatException)
        {
            KeyType = "(malformed)";
        }

        try
        {
            PublicKey = SshPublicKey.ParseBlob(blob);
        }
        catch (SshFormatException ex)
        {
            UnsupportedReason = ex.Message;
        }
    }

    public ReadOnlySpan<byte> Blob => _blob;

    public string Comment { get; }

    public string KeyType { get; }

    public SshPublicKey? PublicKey { get; }

    public string? UnsupportedReason { get; }

    public bool IsSupported => PublicKey is not null;
}

/// <summary>Client for the ssh-agent protocol (protocol.md §2). Thread-safe; each call uses its own connection.</summary>
public sealed class AgentClient(IAgentTransport transport)
{
    public IAgentTransport Transport { get; } = transport ?? throw new ArgumentNullException(nameof(transport));

    public async Task<IReadOnlyList<AgentIdentity>> ListIdentitiesAsync(CancellationToken cancellationToken = default)
    {
        var (type, payload) = await RequestAsync(AgentProtocol.RequestIdentities, ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
        if (AgentProtocol.IsFailure(type))
        {
            throw new AgentFailureException("agent refused to list identities");
        }

        if (type != AgentProtocol.IdentitiesAnswer)
        {
            throw new AgentProtocolException($"expected identities answer ({AgentProtocol.IdentitiesAnswer}), got message type {type}");
        }

        try
        {
            return ParseIdentities(payload);
        }
        catch (SshFormatException ex)
        {
            throw new AgentProtocolException($"malformed identities answer: {ex.Message}", ex);
        }
    }

    private static List<AgentIdentity> ParseIdentities(byte[] payload)
    {
        var reader = new SshReader(payload);
        var count = reader.ReadUInt32();
        if (count > AgentProtocol.MaxIdentities)
        {
            throw new SshFormatException($"agent claims {count} identities (limit {AgentProtocol.MaxIdentities})");
        }

        var identities = new List<AgentIdentity>((int)count);
        for (var i = 0; i < count; i++)
        {
            var blob = reader.ReadString().ToArray();
            // Comments are arbitrary bytes in OpenSSH; decode leniently for display.
            var comment = Encoding.UTF8.GetString(reader.ReadString());
            identities.Add(new AgentIdentity(blob, comment));
        }

        reader.EnsureAtEnd();
        return identities;
    }

    /// <summary>
    /// Asks the agent to sign <paramref name="data"/> with <paramref name="key"/>. RSA keys always request
    /// <c>rsa-sha2-512</c>; a reply with a disallowed algorithm (e.g. SHA-1 <c>ssh-rsa</c>) is rejected.
    /// </summary>
    public async Task<SshSignature> SignAsync(SshPublicKey key, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var flags = key is RsaPublicKey ? AgentProtocol.FlagRsaSha512 : 0u;
        var request = new SshWriter().WriteString(key.Blob).WriteString(data.Span).WriteUInt32(flags).ToArray();

        var (type, payload) = await RequestAsync(AgentProtocol.SignRequest, request, cancellationToken).ConfigureAwait(false);
        if (AgentProtocol.IsFailure(type))
        {
            throw new AgentFailureException($"agent refused to sign with {key} (key not loaded, or confirmation declined)");
        }

        if (type != AgentProtocol.SignResponse)
        {
            throw new AgentProtocolException($"expected sign response ({AgentProtocol.SignResponse}), got message type {type}");
        }

        SshSignature signature;
        try
        {
            var reader = new SshReader(payload);
            signature = SshSignature.Parse(reader.ReadString());
            reader.EnsureAtEnd();
        }
        catch (SshFormatException ex)
        {
            throw new AgentProtocolException($"malformed sign response: {ex.Message}", ex);
        }

        if (!key.IsSignatureAlgorithmAllowed(signature.Algorithm))
        {
            throw new AgentProtocolException($"agent signed with '{signature.Algorithm}', which isn't allowed for {key.KeyType}");
        }

        return signature;
    }

    /// <summary>A signer for one of the agent's identities.</summary>
    public ISshSigner GetSigner(AgentIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (identity.PublicKey is null)
        {
            throw new ArgumentException($"agent key '{identity.Comment}' ({identity.KeyType}) isn't supported: {identity.UnsupportedReason}", nameof(identity));
        }

        return new AgentSigner(this, identity.PublicKey);
    }

    private async Task<(byte Type, byte[] Payload)> RequestAsync(byte type, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        var stream = await Transport.ConnectAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            try
            {
                await AgentProtocol.WriteMessageAsync(stream, type, payload, cancellationToken).ConfigureAwait(false);
                return await AgentProtocol.ReadMessageAsync(stream, cancellationToken).ConfigureAwait(false);
            }
            catch (IOException ex)
            {
                throw new AgentProtocolException($"connection to ssh-agent at {Transport.Description} failed: {ex.Message}", ex);
            }
        }
    }

    private sealed class AgentSigner(AgentClient client, SshPublicKey publicKey) : ISshSigner
    {
        public SshPublicKey PublicKey { get; } = publicKey;

        public async ValueTask<SshSignature> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            await client.SignAsync(PublicKey, data, cancellationToken).ConfigureAwait(false);
    }
}
