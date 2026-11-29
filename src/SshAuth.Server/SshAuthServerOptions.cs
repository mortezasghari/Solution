namespace SshAuth.Server;

public sealed class SshAuthServerOptions
{
    public const string Section = "SshAuth";

    /// <summary>PKCS#12 file holding the TLS certificate. Created (self-signed) on first run if missing.</summary>
    public string TlsCertificatePath { get; set; } = "config/tls.pfx";

    /// <summary>The server's SSH host key (OpenSSH format, Ed25519). Generated with mode 0600 on first run if missing.</summary>
    public string HostKeyPath { get; set; } = "config/ssh_host_ed25519_key";

    /// <summary>
    /// <c>host[:port]</c> names the host key vouches for. Empty means "the addresses Kestrel is bound
    /// to" (plus 127.0.0.1 and [::1] for localhost). Required when binding to a wildcard address.
    /// </summary>
    public string[] PublicAuthorities { get; set; } = [];
}
