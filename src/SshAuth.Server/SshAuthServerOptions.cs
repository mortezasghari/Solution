namespace SshAuth.Server;

public sealed class SshAuthServerOptions
{
    public const string Section = "SshAuth";

    /// <summary>PKCS#12 file holding the TLS certificate. Created (self-signed) on first run if missing.</summary>
    public string TlsCertificatePath { get; set; } = "config/tls.pfx";
}
