using SshAuth.Core.Ssh;

namespace SshAuth.Agent;

/// <summary>
/// Something that holds a private key and can sign with it: an ssh-agent identity or a key file.
/// Signers produce raw SSH signatures; <see cref="SshSigSigner"/> wraps them into SSHSIG.
/// </summary>
public interface ISshSigner
{
    SshPublicKey PublicKey { get; }

    /// <summary>
    /// Signs <paramref name="data"/> exactly as given. RSA signers must use <c>rsa-sha2-512</c>;
    /// ECDSA and Ed25519 signers use the key's own algorithm.
    /// </summary>
    ValueTask<SshSignature> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);
}

/// <summary>Thrown when a signer returns a signature that doesn't verify against its own public key.</summary>
public sealed class SignerException : Exception
{
    public SignerException()
    {
    }

    public SignerException(string message)
        : base(message)
    {
    }

    public SignerException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Produces SSHSIG containers (protocol.md §1.3) from any <see cref="ISshSigner"/>.</summary>
public static class SshSigSigner
{
    /// <summary>
    /// Signs <paramref name="message"/> under <paramref name="namespace"/>. The result is verified against
    /// the signer's public key before it is returned, so a misbehaving agent (wrong key, SHA-1 RSA,
    /// corrupted reply) fails here rather than at the server.
    /// </summary>
    public static async ValueTask<SshSigContainer> SignSshSigAsync(
        this ISshSigner signer,
        string @namespace,
        ReadOnlyMemory<byte> message,
        string hashAlgorithm = SshSig.HashSha512,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signer);
        var signedData = SshSig.BuildSignedData(@namespace, hashAlgorithm, message.Span);
        var signature = await signer.SignAsync(signedData, cancellationToken).ConfigureAwait(false);
        var container = new SshSigContainer(signer.PublicKey.Blob, @namespace, hashAlgorithm, signature);

        var check = SshSig.Verify(container, message.Span, @namespace, signer.PublicKey);
        if (!check.IsValid)
        {
            throw new SignerException($"signer for {signer.PublicKey} produced an invalid signature ({check})");
        }

        return container;
    }
}
