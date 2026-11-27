namespace SshAuth.Core.Ssh;

internal static class Base64
{
    /// <summary>Standard base64 without '=' padding, as OpenSSH fingerprints use.</summary>
    public static string EncodeNoPadding(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes).TrimEnd('=');
}
