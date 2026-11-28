using SshAuth.Agent;

namespace SshAuth.Core.Tests.Agent;

/// <summary>Roadmap 2.5: every OS's path rules, tested on any OS through injected inputs.</summary>
[Trait("Roadmap", "2.5")]
public class ClientPathsTests
{
    private static Func<string, string?> Env(params (string Name, string Value)[] vars) =>
        name => vars.FirstOrDefault(v => v.Name == name).Value;

    [Fact]
    public void Linux_defaults()
    {
        var paths = ClientPaths.Resolve(ClientPlatform.Linux, Env(), "/home/alice");

        Assert.Equal("/home/alice/.ssh", paths.KeyDirectory);
        Assert.Equal("/home/alice/.config/sshpoc", paths.ConfigDirectory);
        Assert.Equal("/home/alice/.config/sshpoc/known_hosts", paths.KnownHostsFile);
        Assert.Equal("/home/alice/.config/sshpoc/sessions.json", paths.SessionsFile);
        Assert.Equal(["/home/alice/.ssh/id_ed25519", "/home/alice/.ssh/id_ecdsa", "/home/alice/.ssh/id_rsa"], paths.DefaultKeyFiles);
    }

    [Theory]
    [InlineData("/xdg", "/xdg/sshpoc")]
    [InlineData("/xdg/", "/xdg/sshpoc")]
    [InlineData("relative/dir", "/home/alice/.config/sshpoc")] // XDG requires absolute paths
    [InlineData("", "/home/alice/.config/sshpoc")]
    public void Linux_honours_absolute_xdg_config_home(string xdg, string expected)
    {
        var paths = ClientPaths.Resolve(ClientPlatform.Linux, Env(("XDG_CONFIG_HOME", xdg)), "/home/alice");

        Assert.Equal(expected, paths.ConfigDirectory);
        Assert.Equal("/home/alice/.ssh", paths.KeyDirectory);
    }

    [Fact]
    public void MacOS_uses_dot_config_and_ignores_xdg()
    {
        var paths = ClientPaths.Resolve(ClientPlatform.MacOS, Env(("XDG_CONFIG_HOME", "/xdg")), "/Users/alice/");

        Assert.Equal("/Users/alice/.ssh", paths.KeyDirectory);
        Assert.Equal("/Users/alice/.config/sshpoc", paths.ConfigDirectory);
    }

    [Fact]
    public void Windows_uses_appdata_and_userprofile_ssh()
    {
        var paths = ClientPaths.Resolve(ClientPlatform.Windows, Env(("APPDATA", @"C:\Users\alice\AppData\Roaming")), @"C:\Users\alice");

        Assert.Equal(@"C:\Users\alice\.ssh", paths.KeyDirectory);
        Assert.Equal(@"C:\Users\alice\AppData\Roaming\sshpoc", paths.ConfigDirectory);
        Assert.Equal(@"C:\Users\alice\AppData\Roaming\sshpoc\known_hosts", paths.KnownHostsFile);
        Assert.Equal(@"C:\Users\alice\.ssh\id_ed25519", paths.DefaultKeyFiles[0]);
    }

    [Fact]
    public void Windows_without_appdata_falls_back_to_roaming_under_the_profile()
    {
        var paths = ClientPaths.Resolve(ClientPlatform.Windows, Env(), @"C:\Users\alice");

        Assert.Equal(@"C:\Users\alice\AppData\Roaming\sshpoc", paths.ConfigDirectory);
    }

    [Fact]
    public void Current_user_paths_are_rooted_and_match_this_platform()
    {
        var paths = ClientPaths.ForCurrentUser();

        Assert.Equal(ClientPaths.CurrentPlatform, paths.Platform);
        Assert.True(Path.IsPathRooted(paths.KeyDirectory), paths.KeyDirectory);
        Assert.True(Path.IsPathRooted(paths.ConfigDirectory), paths.ConfigDirectory);
        Assert.EndsWith(".ssh", paths.KeyDirectory, StringComparison.Ordinal);
        Assert.EndsWith(ClientPaths.AppDirectoryName, paths.ConfigDirectory, StringComparison.Ordinal);
    }

    [Fact]
    public void Empty_home_is_an_argument_error()
    {
        Assert.Throws<ArgumentException>(() => ClientPaths.Resolve(ClientPlatform.Linux, Env(), ""));
    }
}
