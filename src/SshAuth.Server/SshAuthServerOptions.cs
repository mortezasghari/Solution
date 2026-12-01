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

    /// <summary>Data Protection key ring; it protects bearer tokens, so it must persist for tokens to survive a restart.</summary>
    public string DataProtectionKeysPath { get; set; } = "config/dp-keys";

    /// <summary>Like <c>sshd_config</c>: when false, <c>/auth/register</c> returns <c>403</c> (R6).</summary>
    public bool AllowRegistration { get; set; } = true;

    /// <summary>Like <c>sshd_config</c>'s <c>PasswordAuthentication</c>: when false, no account can log in or refresh with a password (R6).</summary>
    public bool PasswordAuthentication { get; set; } = true;

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>Register and login requests allowed per client address per <see cref="AuthRateLimitWindow"/>; more get <c>429</c>.</summary>
    public int AuthRateLimitPermits { get; set; } = 10;

    public TimeSpan AuthRateLimitWindow { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>How far a signed request's or key proof's <c>ts</c> may be from the server's clock (§3.3 step 3). Nonces are kept for twice this.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>The largest body an SSH-signed request may have; it's buffered to be hashed (§3.3 step 5). Larger gets <c>413</c>.</summary>
    public long MaxBodyBytesForSigning { get; set; } = 1024 * 1024;
}
