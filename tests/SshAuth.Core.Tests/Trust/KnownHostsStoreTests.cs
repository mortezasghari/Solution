using SshAuth.Client.Trust;
using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Support;
using SshAuth.KeyFile;

namespace SshAuth.Core.Tests.Trust;

/// <summary>Roadmap 3.4: <c>known_hosts</c> lookup, trust on first use and mismatch detection.</summary>
[Trait("Roadmap", "3.4")]
public sealed class KnownHostsStoreTests : IDisposable
{
    private readonly ShortTempDir _dir = new();

    public void Dispose() => _dir.Dispose();

    private static SshPublicKey NewKey() => OpenSshKeyWriter.GenerateEd25519("k").PublicKey;

    private KnownHostsStore Store(string name = "known_hosts") => new(_dir.File(name));

    [Fact]
    public void Missing_file_means_every_host_is_unknown()
    {
        var check = Store().Check("example.com:443", NewKey());

        Assert.Equal(HostKeyStatus.Unknown, check.Status);
        Assert.Empty(check.KnownEntries);
    }

    [Fact]
    public void Added_host_matches_and_a_different_key_is_a_mismatch()
    {
        var store = Store();
        var key = NewKey();

        store.Add("example.com:443", key);

        Assert.Equal(HostKeyStatus.Match, store.Check("example.com:443", key).Status);
        var mismatch = store.Check("example.com:443", NewKey());
        Assert.Equal(HostKeyStatus.Mismatch, mismatch.Status);
        Assert.Equal(key, Assert.Single(mismatch.KnownEntries).Key);
    }

    [Fact]
    public void Ports_are_distinct_hosts()
    {
        var store = Store();
        store.Add("example.com:5001", NewKey());

        Assert.Equal(HostKeyStatus.Unknown, store.Check("example.com:5002", NewKey()).Status);
        Assert.Equal(HostKeyStatus.Unknown, store.Check("example.com:443", NewKey()).Status);
    }

    [Fact]
    public void Several_hosts_each_keep_their_own_key()
    {
        var store = Store();
        var keys = Enumerable.Range(0, 3).Select(_ => NewKey()).ToList();
        for (var i = 0; i < keys.Count; i++)
        {
            store.Add($"host{i}:443", keys[i]);
        }

        for (var i = 0; i < keys.Count; i++)
        {
            Assert.Equal(HostKeyStatus.Match, store.Check($"host{i}:443", keys[i]).Status);
            Assert.Equal(HostKeyStatus.Mismatch, store.Check($"host{i}:443", keys[(i + 1) % keys.Count]).Status);
        }
    }

    [Fact]
    public void File_format_is_authority_then_openssh_public_key()
    {
        var store = Store();
        var key = NewKey();

        store.Add("[::1]:5001", key);

        Assert.Equal($"[::1]:5001 {key.ToText()}\n", File.ReadAllText(store.Path));
        Assert.StartsWith("[::1]:5001 ssh-ed25519 AAAA", File.ReadAllText(store.Path), StringComparison.Ordinal);
    }

    [Fact]
    public void Comments_blank_lines_crlf_and_unparsable_lines_are_tolerated_and_kept()
    {
        var key = NewKey();
        var original = $"# my servers\r\n\r\n   \r\ngarbage line here\r\nexample.com:443 {key.ToText()} trailing comment\r\nbroken:443 ssh-ed25519 !!!notbase64\r\n";
        File.WriteAllText(_dir.File("known_hosts"), original);
        var store = Store();

        var entry = Assert.Single(store.Entries());
        Assert.Equal(("example.com:443", key, 5), (entry.Authority, entry.Key, entry.LineNumber));
        Assert.Equal(HostKeyStatus.Match, store.Check("example.com:443", key).Status);

        store.Add("other:443", key);
        Assert.StartsWith(original, File.ReadAllText(store.Path), StringComparison.Ordinal);
        Assert.Equal(2, store.Entries().Count);
    }

    [Fact]
    public void Appending_to_a_file_without_a_final_newline_starts_a_new_line()
    {
        var first = NewKey();
        File.WriteAllText(_dir.File("known_hosts"), $"a:443 {first.ToText()}");
        var store = Store();

        store.Add("b:443", NewKey());

        Assert.Equal(2, store.Entries().Count);
        Assert.Equal(HostKeyStatus.Match, store.Check("a:443", first).Status);
    }

    [Fact]
    public void Add_creates_missing_directories()
    {
        var store = new KnownHostsStore(_dir.File(Path.Combine("deep", "er", "known_hosts")));

        store.Add("x:443", NewKey());

        Assert.Single(store.Entries());
    }

    [Fact]
    public void A_second_matching_line_for_the_same_host_still_matches()
    {
        // As in OpenSSH, a host may be listed with more than one key; any of them matches.
        var (a, b) = (NewKey(), NewKey());
        var store = Store();
        store.Add("x:443", a);
        store.Add("x:443", b);

        Assert.Equal(HostKeyStatus.Match, store.Check("x:443", b).Status);
        Assert.Equal(HostKeyStatus.Mismatch, store.Check("x:443", NewKey()).Status);
    }

    [Theory]
    [InlineData("")]
    [InlineData("has space:443")]
    public void Invalid_authorities_are_not_written(string authority)
    {
        Assert.Throws<ArgumentException>(() => Store().Add(authority, NewKey()));
    }
}
