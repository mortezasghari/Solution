using BcEd25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

namespace SshAuth.Core.Ssh;

/// <summary><c>ssh-ed25519</c> (RFC 8709): <c>string type, string pk[32]</c>. Uses BouncyCastle (architecture D7).</summary>
public sealed class Ed25519PublicKey : SshPublicKey
{
    public const int PublicKeySize = 32;
    public const int SignatureSize = 64;

    private readonly byte[] _publicKey;

    private Ed25519PublicKey(byte[] publicKey, byte[] blob)
        : base(blob)
    {
        _publicKey = publicKey;
    }

    public override string KeyType => SshKeyTypes.Ed25519;

    public override int KeySizeBits => 256;

    public ReadOnlySpan<byte> PublicKey => _publicKey;

    public static Ed25519PublicKey FromRaw(ReadOnlySpan<byte> publicKey)
    {
        var blob = new SshWriter().WriteUtf8(SshKeyTypes.Ed25519).WriteString(publicKey).ToArray();
        return (Ed25519PublicKey)ParseBlob(blob);
    }

    internal static Ed25519PublicKey Read(ref SshReader reader, byte[] blob)
    {
        var pk = reader.ReadString();
        if (pk.Length != PublicKeySize)
        {
            throw new SshFormatException($"ed25519 public key must be {PublicKeySize} bytes, got {pk.Length}");
        }

        var publicKey = pk.ToArray();
        if (!BcEd25519.ValidatePublicKeyFull(publicKey, 0))
        {
            throw new SshFormatException("ed25519 public key is not a valid curve point");
        }

        return new Ed25519PublicKey(publicKey, blob);
    }

    public override bool IsSignatureAlgorithmAllowed(string algorithm) => algorithm == SshKeyTypes.Ed25519;

    private protected override bool VerifyCore(ReadOnlySpan<byte> data, SshSignature signature)
    {
        var sig = signature.Signature.Span;
        if (sig.Length != SignatureSize)
        {
            return false;
        }

        var message = data.ToArray();
        return BcEd25519.Verify(sig.ToArray(), 0, _publicKey, 0, message, 0, message.Length);
    }
}
