using System.Reflection;
using System.Text.Json;
using SshAuth.Contracts;

namespace SshAuth.Core.Tests.Contracts;

/// <summary>Roadmap 3.1: every DTO goes through the source-generated context (no reflection), in camelCase.</summary>
[Trait("Roadmap", "3.1")]
public class ContractsJsonTests
{
    private static readonly JsonSerializerOptions NoReflection = new() { TypeInfoResolver = ContractsJsonContext.Default };

    public static TheoryData<object, string> Samples => new()
    {
        { new HealthResponse("ok", "abc"), """{"status":"ok","tlsCertSha256":"abc"}""" },
        { new HostProofRequest("chal"), """{"challenge":"chal"}""" },
        { new HostProofResponse("ssh-ed25519 AAAA", "c2ln", "hash"), """{"hostKey":"ssh-ed25519 AAAA","sig":"c2ln","certSha256":"hash"}""" },
        { new ErrorResponse("nope"), """{"error":"nope"}""" },
        { new ProblemResponse("Bad", 400, "why", new Dictionary<string, string[]> { ["PasswordTooShort"] = ["too short"] }), """{"title":"Bad","status":400,"detail":"why","errors":{"PasswordTooShort":["too short"]}}""" },
        { new RegisterRequest("alice", "pw"), """{"username":"alice","password":"pw"}""" },
        { new RegisterResponse("alice"), """{"username":"alice"}""" },
        { new LoginRequest("alice", "pw"), """{"username":"alice","password":"pw"}""" },
        { new RefreshRequest("rt"), """{"refreshToken":"rt"}""" },
        { new AccessTokenResponse("Bearer", "at", 900, "rt"), """{"tokenType":"Bearer","accessToken":"at","expiresIn":900,"refreshToken":"rt"}""" },
        { new WhoAmIResponse("alice", "pwd"), """{"username":"alice","method":"pwd","fingerprint":null}""" },
        { new AccountResponse("id-1", "alice", true, true, [Key]), """{"id":"id-1","username":"alice","passwordLoginEnabled":true,"hasPassword":true,"keys":[""" + KeyJson + "]}" },
        { Key, KeyJson },
        { new AddKeyRequest("ssh-ed25519 AAAA", "laptop", 1764280000, "n", "p"), """{"publicKey":"ssh-ed25519 AAAA","comment":"laptop","ts":1764280000,"nonce":"n","proof":"p"}""" },
    };

    private static readonly AccountKey Key = new("SHA256:x", "ssh-ed25519", "laptop", new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), null);

    private const string KeyJson = """{"fingerprint":"SHA256:x","keyType":"ssh-ed25519","comment":"laptop","createdAt":"2026-01-02T03:04:05+00:00","lastUsedAt":null}""";

    [Theory]
    [MemberData(nameof(Samples))]
    public void Round_trips_through_the_generated_context(object dto, string expectedJson)
    {
        var info = ContractsJsonContext.Default.GetTypeInfo(dto.GetType());
        Assert.NotNull(info);

        var json = JsonSerializer.Serialize(dto, info);
        Assert.Equal(expectedJson, json);
        // Records with collections compare those by reference, so compare the re-serialized form.
        Assert.Equal(expectedJson, JsonSerializer.Serialize(JsonSerializer.Deserialize(json, info), info));
    }

    [Fact]
    public void Every_public_contract_type_is_in_the_context()
    {
        var types = typeof(HostProofRequest).Assembly.GetExportedTypes()
            .Where(t => t != typeof(ContractsJsonContext) && !t.IsAbstract);

        Assert.All(types, type => Assert.True(ContractsJsonContext.Default.GetTypeInfo(type) is not null, $"{type.Name} is missing a [JsonSerializable] entry"));
        Assert.Equal(Samples.Count, types.Count());
    }

    [Fact]
    public void Missing_required_members_are_rejected()
    {
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize("{}", ContractsJsonContext.Default.HostProofResponse));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize("""{"hostKey":"x","sig":"y"}""", ContractsJsonContext.Default.HostProofResponse));
    }

    [Fact]
    public void Unknown_members_are_ignored_for_forward_compatibility()
    {
        var response = JsonSerializer.Deserialize("""{"status":"ok","tlsCertSha256":"h","extra":1}""", ContractsJsonContext.Default.HealthResponse);

        Assert.Equal(new HealthResponse("ok", "h"), response);
    }

    [Fact]
    public void Serializing_an_unknown_type_fails_instead_of_falling_back_to_reflection()
    {
        Assert.ThrowsAny<NotSupportedException>(() => JsonSerializer.Serialize(new { a = 1 }, NoReflection));
    }

    [Fact]
    public void Contracts_assembly_has_no_dependencies_beyond_the_framework()
    {
        var references = typeof(HostProofRequest).Assembly.GetReferencedAssemblies().Select(a => a.Name!);

        Assert.DoesNotContain(references, name => name.StartsWith("SshAuth.", StringComparison.Ordinal));
        Assert.Contains(typeof(HostProofRequest).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>(), a => a is { Key: "IsTrimmable", Value: "True" });
    }
}
