using System.CommandLine;
using System.Reflection;
using System.Xml.Linq;
using SshAuth.Client.Commands;
using SshAuth.Core.Tests.Roadmap;

namespace SshAuth.Core.Tests.Agent;

/// <summary>
/// Roadmap 2.7: the client never loads an SSH private key. Signing goes through ssh-agent only,
/// and the private-key parser (<c>SshAuth.KeyFile</c>) isn't part of the client at all, so it
/// can't end up in the native binary either.
/// </summary>
[Trait("Roadmap", "2.7")]
public class ClientKeyIsolationTests
{
    private const string KeyFileAssembly = "SshAuth.KeyFile";

    [Fact]
    public void Client_project_graph_does_not_include_the_key_file_project()
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new Stack<string>([Path.Combine(Repo.Root, "src", "SshAuth.Client", "SshAuth.Client.csproj")]);
        while (pending.TryPop(out var project))
        {
            if (!visited.Add(Path.GetFullPath(project)))
            {
                continue;
            }

            foreach (var reference in XDocument.Load(project).Descendants("ProjectReference"))
            {
                var path = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(project)!, reference.Attribute("Include")!.Value.Replace('\\', Path.DirectorySeparatorChar)));
                pending.Push(path);
            }
        }

        Assert.Contains(visited, p => p.EndsWith("SshAuth.Agent.csproj", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(visited, p => p.EndsWith(KeyFileAssembly + ".csproj", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Client_assembly_closure_does_not_reference_the_key_file_assembly()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var pending = new Stack<Assembly>([typeof(SignCommand).Assembly]);
        while (pending.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                Assert.NotEqual(KeyFileAssembly, name.Name);
                if (name.Name!.StartsWith("SshAuth.", StringComparison.Ordinal) && seen.Add(name.Name))
                {
                    pending.Push(Assembly.Load(name));
                }
            }
        }

        Assert.Contains("SshAuth.Agent", seen);
    }

    [Fact]
    public void Sign_has_no_key_file_option()
    {
        var root = new RootCommand { SignCommand.Create() };

        var result = root.Parse(["sign", "-n", "sshpoc-request-v1", "--key-file", "id_ed25519"]);

        Assert.NotEmpty(result.Errors);
        Assert.DoesNotContain(SignCommand.Create().Options, o => o.Name.Contains("file", StringComparison.OrdinalIgnoreCase));
    }
}
