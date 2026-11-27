using System.Text.Json;

namespace SshAuth.Core.Tests.Vectors;

public sealed record KeyVector(string Name, string Private, string Public, string Fingerprint);

public sealed record SignatureVector(string Key, string Message, string Namespace, string HashAlgorithm, string Signature);

public sealed record VectorManifest(string Generator, IReadOnlyList<KeyVector> Keys, IReadOnlyList<SignatureVector> Signatures);

/// <summary>Loads the committed ssh-keygen vectors (tests/vectors) from the test output directory.</summary>
public static class VectorSet
{
    public static string Root { get; } = Path.Combine(AppContext.BaseDirectory, "vectors");

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private static readonly Lazy<VectorManifest> LazyManifest = new(() =>
        JsonSerializer.Deserialize<VectorManifest>(File.ReadAllBytes(Path.Combine(Root, "manifest.json")), JsonOptions)
        ?? throw new InvalidOperationException("empty vector manifest"));

    public static VectorManifest Manifest => LazyManifest.Value;

    public static byte[] Read(string relativePath) => File.ReadAllBytes(Path.Combine(Root, relativePath));

    public static string ReadText(string relativePath) => File.ReadAllText(Path.Combine(Root, relativePath));

    public static KeyVector Key(string name) => Manifest.Keys.Single(k => k.Name == name);

    public static SignatureVector Signature(string path) => Manifest.Signatures.Single(s => s.Signature == path);

    /// <summary>
    /// Theory data keyed by signature path: a plain string serializes, so each vector shows up as
    /// its own test case in the runner.
    /// </summary>
    public static TheoryData<string> SignaturePaths()
    {
        var data = new TheoryData<string>();
        foreach (var s in Manifest.Signatures)
        {
            data.Add(s.Signature);
        }

        return data;
    }

    public static TheoryData<string> KeyNames()
    {
        var data = new TheoryData<string>();
        foreach (var k in Manifest.Keys)
        {
            data.Add(k.Name);
        }

        return data;
    }
}
