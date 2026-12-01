using System.Text.Json;
using SshAuth.Client.Accounts;
using SshAuth.Core.Tests.Support;

namespace SshAuth.Core.Tests.Accounts;

/// <summary>Roadmap 4.6: <c>sessions.json</c> (protocol.md §7.4).</summary>
[Trait("Roadmap", "4.6")]
public sealed class SessionStoreTests : IDisposable
{
    private readonly ShortTempDir _dir = new();

    public void Dispose() => _dir.Dispose();

    private SessionStore Store() => new(_dir.File(Path.Combine("sshpoc", "sessions.json")));

    [Fact]
    public void A_missing_file_has_no_sessions()
    {
        Assert.Null(Store().Get("localhost:5001"));
        Assert.False(Store().Remove("localhost:5001"));
        Assert.False(File.Exists(Store().Path)); // removing nothing writes nothing
    }

    [Fact]
    public void The_file_has_the_protocol_format()
    {
        Store().Set("localhost:5001", new SessionEntry("alice", "rt-1"));
        Store().Set("example.com:443", new SessionEntry("bob", "rt-2", "SHA256:abc"));

        using var json = JsonDocument.Parse(File.ReadAllText(Store().Path));
        var root = json.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.Equal(["example.com:443", "localhost:5001"], root.EnumerateObject().Select(p => p.Name));
        var alice = root.GetProperty("localhost:5001");
        Assert.Equal("alice", alice.GetProperty("username").GetString());
        Assert.Equal("rt-1", alice.GetProperty("refreshToken").GetString());
        Assert.False(alice.TryGetProperty("lastWorkingKey", out _)); // omitted until phase 5 sets it
        Assert.Equal("SHA256:abc", root.GetProperty("example.com:443").GetProperty("lastWorkingKey").GetString());
        Assert.DoesNotContain("accessToken", File.ReadAllText(Store().Path), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Entries_are_per_authority_and_replace_each_other()
    {
        Store().Set("a:443", new SessionEntry("alice", "1"));
        Store().Set("a:8443", new SessionEntry("alice", "2"));
        Store().Set("a:443", new SessionEntry("carol", "3"));

        Assert.Equal(new SessionEntry("carol", "3"), Store().Get("a:443"));
        Assert.Equal(new SessionEntry("alice", "2"), Store().Get("a:8443"));
        Assert.Null(Store().Get("A:443")); // authorities are already canonical (lowercase); no folding here
    }

    [Fact]
    public void Remove_deletes_only_that_entry()
    {
        Store().Set("a:443", new SessionEntry("alice", "1"));
        Store().Set("b:443", new SessionEntry("bob", "2"));

        Assert.True(Store().Remove("a:443"));

        Assert.Null(Store().Get("a:443"));
        Assert.Equal("bob", Store().Get("b:443")!.Username);
    }

    [Fact]
    public void The_file_is_mode_0600_and_its_directory_0700()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes don't exist on Windows");
            return;
        }

        Store().Set("a:443", new SessionEntry("alice", "1"));

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Store().Path));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.GetDirectoryName(Store().Path)!));
    }

    [Fact]
    public void Rewriting_tightens_a_file_that_was_made_readable()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes don't exist on Windows");
            return;
        }

        Store().Set("a:443", new SessionEntry("alice", "1"));
        File.SetUnixFileMode(Store().Path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

        Store().Set("a:443", new SessionEntry("alice", "2"));

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Store().Path));
    }

    [Fact]
    public void Writes_leave_no_temp_files_behind()
    {
        Store().Set("a:443", new SessionEntry("alice", "1"));
        Store().Set("a:443", new SessionEntry("alice", "2"));
        Store().Remove("a:443");

        Assert.Equal(["sessions.json"], Directory.EnumerateFiles(Path.GetDirectoryName(Store().Path)!).Select(Path.GetFileName));
        Assert.Equal("{}", File.ReadAllText(Store().Path).Trim());
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{"a:443": {"username": 5, "refreshToken": "x"}}""")]
    [InlineData("""{"a:443": []}""")]
    public void A_corrupt_file_is_an_error_that_names_it(string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Store().Path)!);
        File.WriteAllText(Store().Path, content);

        var error = Assert.Throws<InvalidDataException>(() => Store().Get("a:443"));

        Assert.Contains(Store().Path, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Unknown_members_from_a_newer_client_are_tolerated()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Store().Path)!);
        File.WriteAllText(Store().Path, """{"a:443": {"username": "alice", "refreshToken": "x", "future": 1}}""");

        Assert.Equal(new SessionEntry("alice", "x"), Store().Get("a:443"));
    }

    [Fact]
    [Trait("Roadmap", "5.6")]
    public void A_key_only_entry_round_trips_without_password_fields()
    {
        Store().Set("a:443", new SessionEntry(LastWorkingKey: "SHA256:k"));

        Assert.Equal(new SessionEntry(null, null, "SHA256:k"), Store().Get("a:443"));
        Assert.False(Store().Get("a:443")!.HasPasswordSession);
        Assert.DoesNotContain("username", File.ReadAllText(Store().Path), StringComparison.Ordinal);
        Assert.DoesNotContain("hasPasswordSession", File.ReadAllText(Store().Path), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Roadmap", "5.6")]
    public void Logout_forgets_the_password_session_but_keeps_the_last_working_key()
    {
        Store().Set("a:443", new SessionEntry("alice", "rt", "SHA256:k"));
        Store().Set("b:443", new SessionEntry("bob", "rt"));

        Assert.True(Store().RemovePasswordSession("a:443"));
        Assert.True(Store().RemovePasswordSession("b:443"));

        Assert.Equal(new SessionEntry(null, null, "SHA256:k"), Store().Get("a:443"));
        Assert.Null(Store().Get("b:443")); // nothing left, so the entry is gone
        Assert.False(Store().RemovePasswordSession("a:443")); // no password session any more
        Assert.False(Store().RemovePasswordSession("c:443"));
    }
}
