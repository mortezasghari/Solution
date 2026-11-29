using System.Reflection;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Xml.Linq;

namespace SshAuth.Core.Tests.Roadmap;

/// <summary>
/// Roadmap 0.1–0.4: the build configuration the requirements depend on. CI proves the effects
/// (zero-warning builds, AOT publish); these tests stop the configuration from silently drifting.
/// </summary>
public class BuildConfigurationTests
{
    private static XDocument Xml(params string[] parts) => XDocument.Parse(Repo.Read(parts));

    private static IEnumerable<string> ProjectFiles() =>
        Repo.SourceFiles("src", "*.csproj").Concat(Repo.SourceFiles("tests", "*.csproj"));

    private static string? Property(XDocument doc, string name) =>
        doc.Descendants(name).Select(e => e.Value.Trim()).LastOrDefault();

    [Fact]
    [Trait("Roadmap", "0.1")]
    public void Solution_lists_exactly_the_projects_on_disk()
    {
        var listed = Xml("Solution.slnx").Descendants("Project").Select(p => p.Attribute("Path")!.Value.Replace('\\', '/')).Order();
        var onDisk = ProjectFiles().Select(Repo.Relative).Order();

        Assert.Equal(onDisk, listed);
    }

    [Fact]
    [Trait("Roadmap", "0.1")]
    public void Solution_has_the_documented_projects()
    {
        var names = ProjectFiles().Select(Path.GetFileNameWithoutExtension).ToHashSet();

        Assert.Superset(new HashSet<string>(["SshAuth.Core", "SshAuth.Agent", "SshAuth.KeyFile", "SshAuth.Contracts", "SshAuth.Server", "SshAuth.Client", "SshAuth.Core.Tests", "SshAuth.Integration.Tests"]), names!);
    }

    [Fact]
    [Trait("Roadmap", "0.2")]
    public void Directory_build_props_sets_the_shared_settings()
    {
        var props = Xml("Directory.Build.props");

        Assert.Equal("net10.0", Property(props, "TargetFramework"));
        Assert.Equal("enable", Property(props, "Nullable"));
        Assert.Equal("true", Property(props, "TreatWarningsAsErrors"));
        Assert.Equal("enable", Property(props, "ImplicitUsings"));
        Assert.Equal("latest-recommended", Property(props, "AnalysisLevel"));
    }

    [Fact]
    [Trait("Roadmap", "0.2")]
    public void No_project_overrides_the_shared_settings()
    {
        foreach (var project in ProjectFiles())
        {
            var doc = XDocument.Parse(File.ReadAllText(project));
            foreach (var name in new[] { "TargetFramework", "TargetFrameworks", "Nullable", "TreatWarningsAsErrors" })
            {
                Assert.True(!doc.Descendants(name).Any(), $"{Repo.Relative(project)} overrides {name}");
            }
        }
    }

    [Fact]
    [Trait("Roadmap", "0.2")]
    public void Assemblies_target_net10()
    {
        foreach (var assembly in new[] { typeof(SshAuth.Core.Ssh.SshReader).Assembly, typeof(BuildConfigurationTests).Assembly })
        {
            Assert.Equal(".NETCoreApp,Version=v10.0", assembly.GetCustomAttribute<TargetFrameworkAttribute>()!.FrameworkName);
        }
    }

    [Fact]
    [Trait("Roadmap", "0.2")]
    public void Global_json_pins_the_10_sdk_band_and_testing_platform()
    {
        using var json = JsonDocument.Parse(Repo.Read("global.json"));

        Assert.StartsWith("10.0.", json.RootElement.GetProperty("sdk").GetProperty("version").GetString(), StringComparison.Ordinal);
        Assert.Equal("latestFeature", json.RootElement.GetProperty("sdk").GetProperty("rollForward").GetString());
        Assert.Equal("Microsoft.Testing.Platform", json.RootElement.GetProperty("test").GetProperty("runner").GetString());
    }

    [Fact]
    [Trait("Roadmap", "0.3")]
    public void Package_versions_are_central_and_complete()
    {
        var central = Xml("Directory.Packages.props");
        Assert.Equal("true", Property(central, "ManagePackageVersionsCentrally"));
        var versions = central.Descendants("PackageVersion").Select(p => p.Attribute("Include")!.Value).ToHashSet();

        foreach (var project in ProjectFiles())
        {
            foreach (var reference in XDocument.Parse(File.ReadAllText(project)).Descendants("PackageReference"))
            {
                var name = reference.Attribute("Include")!.Value;
                Assert.True(reference.Attribute("Version") is null, $"{Repo.Relative(project)} pins {name} locally");
                Assert.True(versions.Contains(name), $"{name} ({Repo.Relative(project)}) has no PackageVersion");
            }
        }
    }

    [Theory]
    [Trait("Roadmap", "0.4")]
    [InlineData("SshAuth.Core")]
    [InlineData("SshAuth.Agent")]
    [InlineData("SshAuth.Contracts")]
    public void Client_libraries_are_marked_aot_compatible(string assemblyName)
    {
        // IsAotCompatible=true stamps the assembly as trimmable and turns on the AOT analyzers.
        var assembly = Assembly.Load(assemblyName);

        var trimmable = assembly.GetCustomAttributes<AssemblyMetadataAttribute>().SingleOrDefault(a => a.Key == "IsTrimmable");
        Assert.True(trimmable?.Value == "True", $"{assemblyName} is not marked IsTrimmable (IsAotCompatible missing?)");

        var project = Xml("src", assemblyName, assemblyName + ".csproj");
        Assert.Equal("true", Property(project, "IsAotCompatible"));
    }

    [Fact]
    [Trait("Roadmap", "0.4")]
    public void Client_is_configured_for_native_aot()
    {
        var project = Xml("src", "SshAuth.Client", "SshAuth.Client.csproj");

        Assert.Equal("true", Property(project, "PublishAot"));
        Assert.Equal("true", Property(project, "InvariantGlobalization"));
        Assert.Equal("sshpoc", Property(project, "AssemblyName"));
    }

    [Fact]
    [Trait("Roadmap", "0.4")]
    public void Server_is_not_required_to_be_aot()
    {
        // Architecture D9: AOT is a client constraint. Guard against copying the client settings over.
        Assert.Null(Property(Xml("src", "SshAuth.Server", "SshAuth.Server.csproj"), "PublishAot"));
    }
}
