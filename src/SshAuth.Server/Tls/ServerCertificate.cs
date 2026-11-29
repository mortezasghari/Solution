using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SshAuth.Core.Protocol;

namespace SshAuth.Server.Tls;

/// <summary>
/// Loads the server TLS certificate, or creates a self-signed one. A self-signed certificate is
/// acceptable by design: clients trust it only after the SSH host proof (protocol.md §4).
/// </summary>
internal static class ServerCertificate
{
    public static X509Certificate2 LoadOrCreate(string path)
    {
        if (File.Exists(path))
        {
            return X509CertificateLoader.LoadPkcs12FromFile(path, password: null);
        }

        var pfx = CreateSelfSignedPfx();
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, pfx);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        // Re-import from PKCS#12: an ephemeral key straight from CreateSelfSigned can't be used by SslStream on Windows.
        return X509CertificateLoader.LoadPkcs12(pfx, password: null);
    }

    private static byte[] CreateSelfSignedPfx()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=sshpoc-server", key, HashAlgorithmName.SHA256);

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        san.AddIpAddress(IPAddress.IPv6Loopback);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));

        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(1));
        return certificate.Export(X509ContentType.Pkcs12);
    }
}

/// <summary>The server's own certificate hash: the <c>tls-cert-sha256</c> value in protocol.md §3.1.</summary>
public sealed class ServerCertificateInfo(X509Certificate2 certificate)
{
    public X509Certificate2 Certificate { get; } = certificate;

    public string Sha256Base64 { get; } = TlsCertificateHash.Compute(certificate.RawData);
}
