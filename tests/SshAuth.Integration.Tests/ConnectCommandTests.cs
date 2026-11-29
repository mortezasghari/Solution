using SshAuth.Client.Commands;
using SshAuth.Client.Trust;
using SshAuth.Core.Ssh;
using SshAuth.KeyFile;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 3.6: <c>sshpoc connect</c> against the real server.</summary>
[Trait("Roadmap", "3.6")]
public sealed class ConnectCommandTests : IAsyncLifetime
{
    private readonly TempConfig _config = new();
    private TestHost? _host;

    private TestHost Host => _host!;

    private string KnownHosts => _config.File("known_hosts");

    public async ValueTask InitializeAsync() => _host = await TestHost.StartAsync(_config.Cert(), _config.HostKey());

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync();
        _config.Dispose();
    }

    private async Task<(int Exit, string Out, string Err)> ConnectAsync(IHostKeyPrompt prompt, string? server = null)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await ConnectCommand.RunAsync(
            new ConnectCommand.ConnectRequest(server ?? Host.BaseAddress.ToString(), KnownHosts, AcceptNew: false),
            prompt, stdout, stderr, TestContext.Current.CancellationToken);
        return (exit, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public async Task First_run_prompts_and_stores_the_key_and_the_second_run_is_silent()
    {
        var first = new RecordingPrompt(true);
        var (exit, stdout, stderr) = await ConnectAsync(first);

        Assert.True(exit == 0, stderr);
        Assert.Equal(1, first.Calls);
        Assert.Equal(Host.HostKey.PublicKey, first.LastKey);
        Assert.Contains($"Connected to 127.0.0.1:{Host.Port}", stdout, StringComparison.Ordinal);
        Assert.Contains($"Host key: {Host.HostKey.PublicKey.Fingerprint} (ED25519)", stdout, StringComparison.Ordinal);
        Assert.Contains(Host.CertSha256, stdout, StringComparison.Ordinal);
        Assert.Equal([$"127.0.0.1:{Host.Port} {Host.HostKey.PublicKey.ToText()}"], File.ReadAllLines(KnownHosts));

        var second = new RecordingPrompt(false); // would refuse, so it must not be asked
        (exit, _, stderr) = await ConnectAsync(second);

        Assert.Equal(0, exit);
        Assert.Equal(0, second.Calls);
        Assert.Empty(stderr);
    }

    [Fact]
    public async Task Declining_a_new_host_exits_1_and_stores_nothing()
    {
        var (exit, stdout, stderr) = await ConnectAsync(new RecordingPrompt(false));

        Assert.Equal(1, exit);
        Assert.Empty(stdout);
        Assert.Contains("Host key verification failed", stderr, StringComparison.Ordinal);
        Assert.False(File.Exists(KnownHosts));
    }

    [Fact]
    public async Task A_changed_host_key_fails_loudly_and_the_file_is_left_alone()
    {
        var (_, other) = OpenSshKeyWriter.GenerateEd25519("old");
        var line = $"127.0.0.1:{Host.Port} {other.ToText()}\n";
        File.WriteAllText(KnownHosts, "# pinned earlier\n" + line);
        var prompt = new RecordingPrompt(true);

        var (exit, stdout, stderr) = await ConnectAsync(prompt);

        Assert.Equal(1, exit);
        Assert.Empty(stdout);
        Assert.Equal(0, prompt.Calls);
        Assert.Contains("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", stderr, StringComparison.Ordinal);
        Assert.Contains(Host.HostKey.PublicKey.Fingerprint, stderr, StringComparison.Ordinal);
        Assert.Contains($"Known key: {other.Fingerprint} (ED25519) in {KnownHosts}:2", stderr, StringComparison.Ordinal);
        Assert.Equal("# pinned earlier\n" + line, File.ReadAllText(KnownHosts));
    }

    [Fact]
    public async Task Accept_new_adds_without_asking_but_never_overrides_a_changed_key()
    {
        var notice = new StringWriter();
        var (exit, _, _) = await ConnectAsync(new ConnectCommand.AcceptNewPrompt(notice));
        Assert.Equal(0, exit);
        Assert.Contains("Permanently added", notice.ToString(), StringComparison.Ordinal);

        var (_, other) = OpenSshKeyWriter.GenerateEd25519("other");
        File.WriteAllText(KnownHosts, $"127.0.0.1:{Host.Port} {other.ToText()}\n");

        (exit, _, _) = await ConnectAsync(new ConnectCommand.AcceptNewPrompt(new StringWriter()));
        Assert.Equal(1, exit);
    }

    [Fact]
    public async Task No_terminal_and_no_accept_new_refuses_an_unknown_host()
    {
        var stderr = new StringWriter();

        var (exit, _, _) = await ConnectAsync(new ConnectCommand.NoTerminalPrompt(stderr));

        Assert.Equal(1, exit);
        Assert.Contains("--accept-new", stderr.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(KnownHosts));
    }

    [Theory]
    [InlineData("yes\n", true, 1)]
    [InlineData("YES\n", true, 1)]
    [InlineData("no\n", false, 1)]
    [InlineData("y\nmaybe\nyes\n", true, 3)]
    [InlineData("", false, 1)] // end of input means no
    public async Task Console_prompt_wants_a_full_yes(string input, bool expected, int questions)
    {
        var stderr = new StringWriter();
        var prompt = new ConnectCommand.ConsolePrompt(new StringReader(input), stderr);

        var accepted = await prompt.ConfirmNewHostAsync("example:443", Host.HostKey.PublicKey, TestContext.Current.CancellationToken);

        Assert.Equal(expected, accepted);
        Assert.Contains(Host.HostKey.PublicKey.Fingerprint, stderr.ToString(), StringComparison.Ordinal);
        Assert.Equal(questions, stderr.ToString().Split("(yes/no)?").Length - 1);
    }

    [Theory]
    [InlineData("http://127.0.0.1:1/")]
    [InlineData("not a url")]
    public async Task Non_https_server_exits_2(string server)
    {
        var (exit, _, stderr) = await ConnectAsync(new RecordingPrompt(true), server);

        Assert.Equal(2, exit);
        Assert.Contains("https://", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unreachable_server_exits_2()
    {
        var (exit, _, stderr) = await ConnectAsync(new RecordingPrompt(true), $"https://127.0.0.1:{TestHost.FreePort()}/");

        Assert.Equal(2, exit);
        Assert.Contains("can't connect", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public void Ed25519_only()
    {
        Assert.Equal(SshKeyTypes.Ed25519, Host.HostKey.PublicKey.KeyType);
    }
}
