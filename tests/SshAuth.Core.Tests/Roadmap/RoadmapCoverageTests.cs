using System.Text.RegularExpressions;

namespace SshAuth.Core.Tests.Roadmap;

/// <summary>
/// Keeps docs/roadmap.md honest. A ticked item (<c>- [x] **1.4** …</c>) counts as finished only if its
/// <c>Proof:</c> line names evidence that exists:
/// <list type="bullet">
/// <item><c>`Roadmap=1.4`</c>: at least one test carries <c>[Trait("Roadmap", "1.4")]</c>. Running
/// <c>dotnet test -- --filter-trait "Roadmap=1.4"</c> then proves the item.</item>
/// <item><c>CI step "Name"</c>: <c>.github/workflows/ci.yml</c> has a step with that exact name.</item>
/// </list>
/// Each trait must also point at a real roadmap item, so tags can't go stale.
/// </summary>
public partial class RoadmapCoverageTests
{
    private sealed record Item(string Id, bool Done, string Block);

    [GeneratedRegex(@"^- \[(?<done>[ x])\] \*\*(?<id>\d+\.\d+)\*\*")]
    private static partial Regex ItemLine();

    [GeneratedRegex(@"`Roadmap=(?<id>\d+\.\d+)`")]
    private static partial Regex TraitProof();

    [GeneratedRegex(@"CI step ""(?<name>[^""]+)""")]
    private static partial Regex CiProof();

    [GeneratedRegex(@"\[Trait\(""Roadmap"",\s*""(?<id>\d+\.\d+)""\)\]")]
    private static partial Regex TraitAttribute();

    [GeneratedRegex(@"^\s*-\s+name:\s*(?<name>.+?)\s*$", RegexOptions.Multiline)]
    private static partial Regex CiStepName();

    private static List<Item> Items()
    {
        var items = new List<Item>();
        string? id = null;
        var done = false;
        var block = new List<string>();

        void Flush()
        {
            if (id is not null)
            {
                items.Add(new Item(id, done, string.Join('\n', block)));
            }
        }

        foreach (var line in Repo.Read("docs", "roadmap.md").Split('\n'))
        {
            var match = ItemLine().Match(line);
            if (match.Success)
            {
                Flush();
                id = match.Groups["id"].Value;
                done = match.Groups["done"].Value == "x";
                block = [line];
            }
            else if (line.StartsWith("- [", StringComparison.Ordinal) || line.StartsWith('#') || line.StartsWith("**Done when", StringComparison.Ordinal))
            {
                Flush();
                id = null;
            }
            else if (id is not null)
            {
                block.Add(line);
            }
        }

        Flush();
        return items;
    }

    private static HashSet<string> TaggedIds() =>
        Repo.SourceFiles("tests", "*.cs")
            .Where(f => !f.EndsWith(nameof(RoadmapCoverageTests) + ".cs", StringComparison.Ordinal))
            .SelectMany(f => TraitAttribute().Matches(File.ReadAllText(f)))
            .Select(m => m.Groups["id"].Value)
            .ToHashSet();

    [Fact]
    public void Roadmap_items_are_numbered_uniquely_and_in_order()
    {
        var ids = Items().Select(i => i.Id).ToList();

        Assert.NotEmpty(ids);
        Assert.Equal(ids.Distinct(), ids);
        Assert.Equal(ids.OrderBy(id => Version.Parse(id)), ids);
    }

    [Fact]
    public void Every_finished_item_has_a_proof_line()
    {
        var missing = Items().Where(i => i.Done && !i.Block.Contains("Proof:", StringComparison.Ordinal)).Select(i => i.Id).ToList();

        Assert.True(missing.Count == 0, $"ticked without a Proof: line: {string.Join(", ", missing)}");
    }

    [Fact]
    public void Every_finished_item_is_backed_by_tests_or_ci_steps_that_exist()
    {
        var tagged = TaggedIds();
        var ciSteps = CiStepName().Matches(Repo.Read(".github", "workflows", "ci.yml")).Select(m => m.Groups["name"].Value.Trim('"', '\'')).ToHashSet();
        var problems = new List<string>();

        foreach (var item in Items().Where(i => i.Done))
        {
            var proof = item.Block[item.Block.IndexOf("Proof:", StringComparison.Ordinal)..];
            var traitIds = TraitProof().Matches(proof).Select(m => m.Groups["id"].Value).ToList();
            var steps = CiProof().Matches(proof).Select(m => m.Groups["name"].Value).ToList();

            if (traitIds.Count == 0 && steps.Count == 0)
            {
                problems.Add($"{item.Id}: Proof: names neither `Roadmap=…` tests nor a CI step");
            }

            problems.AddRange(traitIds.Where(id => id != item.Id).Select(id => $"{item.Id}: proof refers to another item's tests (`Roadmap={id}`)"));
            problems.AddRange(traitIds.Where(id => !tagged.Contains(id)).Select(id => $"{item.Id}: no test has [Trait(\"Roadmap\", \"{id}\")]"));
            problems.AddRange(steps.Where(s => !ciSteps.Contains(s)).Select(s => $"{item.Id}: ci.yml has no step named \"{s}\""));
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void Every_test_tag_points_at_a_roadmap_item()
    {
        var ids = Items().Select(i => i.Id).ToHashSet();
        var stale = TaggedIds().Where(id => !ids.Contains(id)).Order().ToList();

        Assert.True(stale.Count == 0, $"tests tagged with unknown roadmap items: {string.Join(", ", stale)}");
    }
}
