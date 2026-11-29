using System.Text.Json.Serialization;

namespace SshAuth.Contracts;

/// <summary><c>GET /health</c>.</summary>
public sealed record HealthResponse(string Status, string TlsCertSha256);

/// <summary><c>POST /.well-known/sshpoc/host-proof</c> (protocol.md §4).</summary>
public sealed record HostProofRequest(string Challenge);

/// <param name="HostKey">The host key in OpenSSH text form (<c>ssh-ed25519 AAAA…</c>).</param>
/// <param name="Sig">Base64 of the binary SSHSIG blob.</param>
/// <param name="CertSha256">
/// The certificate hash the server signed. Diagnostic only: the client verifies against the hash it
/// saw itself, and uses this value just to explain a mismatch ("something is intercepting TLS").
/// </param>
public sealed record HostProofResponse(string HostKey, string Sig, string CertSha256);

/// <summary>Body of every 4xx the server returns on its own endpoints.</summary>
public sealed record ErrorResponse(string Error);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    RespectRequiredConstructorParameters = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
[JsonSerializable(typeof(HealthResponse))]
[JsonSerializable(typeof(HostProofRequest))]
[JsonSerializable(typeof(HostProofResponse))]
[JsonSerializable(typeof(ErrorResponse))]
public sealed partial class ContractsJsonContext : JsonSerializerContext;
