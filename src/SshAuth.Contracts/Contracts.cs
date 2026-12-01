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

/// <summary>Body of the host-proof endpoint's 4xx responses (§4).</summary>
public sealed record ErrorResponse(string Error);

/// <summary>
/// RFC 9457 problem details, the body of every 4xx from the account endpoints (§7).
/// <paramref name="Errors"/> holds Identity's validation errors by code, for a <c>400</c>.
/// </summary>
public sealed record ProblemResponse(string Title, int Status, string? Detail = null, IReadOnlyDictionary<string, string[]>? Errors = null);

/// <summary><c>POST /auth/register</c> (§7.1).</summary>
public sealed record RegisterRequest(string Username, string Password);

/// <summary>The <c>201</c> body of <c>POST /auth/register</c>: the username as stored (lowercase).</summary>
public sealed record RegisterResponse(string Username);

/// <summary><c>POST /auth/login</c> (§7.1).</summary>
public sealed record LoginRequest(string Username, string Password);

/// <summary><c>POST /auth/refresh</c> (§7.1).</summary>
public sealed record RefreshRequest(string RefreshToken);

/// <summary>Identity's bearer-token response, as <c>MapIdentityApi</c> returns it (§7.1).</summary>
/// <param name="ExpiresIn">Seconds until <paramref name="AccessToken"/> expires.</param>
public sealed record AccessTokenResponse(string TokenType, string AccessToken, long ExpiresIn, string RefreshToken);

/// <summary><c>GET /whoami</c>. <paramref name="Method"/> is <c>pwd</c> or <c>sshkey</c>; the fingerprint is set for <c>sshkey</c>.</summary>
public sealed record WhoAmIResponse(string Username, string Method, string? Fingerprint = null);

/// <summary><c>GET /account</c> (§7.1). <paramref name="Id"/> is what a proof of possession binds to (§8).</summary>
public sealed record AccountResponse(string Id, string Username, bool PasswordLoginEnabled, bool HasPassword, IReadOnlyList<AccountKey> Keys);

/// <summary>One SSH key on an account, as listed by <c>GET /account</c> and returned by <c>POST /account/keys</c>.</summary>
public sealed record AccountKey(string Fingerprint, string KeyType, string Comment, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt);

/// <summary><c>POST /account/keys</c> (§8).</summary>
/// <param name="PublicKey">Text form, <c>type base64</c>.</param>
/// <param name="Ts">Unix time in seconds.</param>
/// <param name="Nonce">16 random bytes, base64url without padding.</param>
/// <param name="Proof">Base64 SSHSIG over the <c>sshpoc-enroll-v1</c> message, made with the new key.</param>
public sealed record AddKeyRequest(string PublicKey, string Comment, long Ts, string Nonce, string Proof);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
[JsonSerializable(typeof(HealthResponse))]
[JsonSerializable(typeof(HostProofRequest))]
[JsonSerializable(typeof(HostProofResponse))]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(ProblemResponse))]
[JsonSerializable(typeof(RegisterRequest))]
[JsonSerializable(typeof(RegisterResponse))]
[JsonSerializable(typeof(LoginRequest))]
[JsonSerializable(typeof(RefreshRequest))]
[JsonSerializable(typeof(AccessTokenResponse))]
[JsonSerializable(typeof(WhoAmIResponse))]
[JsonSerializable(typeof(AccountResponse))]
[JsonSerializable(typeof(AccountKey))]
[JsonSerializable(typeof(AddKeyRequest))]
public sealed partial class ContractsJsonContext : JsonSerializerContext;
