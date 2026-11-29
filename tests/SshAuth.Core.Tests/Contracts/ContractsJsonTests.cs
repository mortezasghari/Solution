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
    };

    [Theory]
    [MemberData(nameof(Samples))]
    public void Round_trips_through_the_generated_context(object dto, string expectedJson)
    {
        var info = ContractsJsonContext.Default.GetTypeInfo(dto.GetType());
        Assert.NotNull(info);

        var json = JsonSerializer.Serialize(dto, info);
        Assert.Equal(expectedJson, json);
        Assert.Equal(dto, JsonSerializer.Deserialize(json, info));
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
