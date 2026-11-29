using System.Diagnostics;
using SshAuth.Agent;
using SshAuth.Core.Ssh;
using SshAuth.KeyFile;
using SshAuth.Server.Identity;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 3.2: the server's SSH host key is generated once, owner-only, and reused.</summary>
[Trait("Roadmap", "3.2")]
public sealed class HostKeyTests : IDisposable
{
    private readonly TempConfig _config = new();

    public void Dispose() => _config.Dispose();

    [Fact]
    public void Generated_on_first_run_then_reused()
    {
        var path = _config.HostKey();

        using var first = ServerHostKey.LoadOrCreate(path);
        using var second = ServerHostKey.LoadOrCreate(path);

        Assert.True(first.Generated);
        Assert.False(second.Generated);
        Assert.IsType<Ed25519PublicKey>(first.PublicKey);
        Assert.Equal(first.PublicKey, second.PublicKey);
        Assert.Equal(first.PublicKey.ToText("sshpoc-host") + "\n", File.ReadAllText(path + ".pub"));
    }

    [Fact]
    public void Private_key_file_is_owner_only()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes don't exist on Windows");
            return;
        }

        using var key = ServerHostKey.LoadOrCreate(_config.HostKey());

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(key.Path));
    }

    [Fact]
    public void Group_readable_host_key_is_refused_like_sshd()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes don't exist on Windows");
            return;
        }

        var path = _config.HostKey();
        ServerHostKey.LoadOrCreate(path).Dispose();
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);

        var ex = Assert.Throws<KeyFileException>(() => ServerHostKey.LoadOrCreate(path));
        Assert.Contains("too open", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Signatures_verify_with_the_public_key()
    {
        using var key = ServerHostKey.LoadOrCreate(_config.HostKey());
        var message = "host key test"u8.ToArray();

        var container = await key.Signer.SignSshSigAsync("sshpoc-host-v1", message, cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(SshSig.Verify(container, message, "sshpoc-host-v1", key.PublicKey).IsValid);
    }

    [Fact]
    public async Task Server_restart_keeps_the_same_host_key()
    {
        string firstFingerprint;
        int port;
        await using (var first = await TestHost.StartAsync(_config.Cert(), _config.HostKey()))
        {
            firstFingerprint = first.HostKey.PublicKey.Fingerprint;
            port = first.Port;
        }

        await using var second = await TestHost.StartAsync(_config.Cert(), _config.HostKey(), port);

        Assert.Equal(firstFingerprint, second.HostKey.PublicKey.Fingerprint);
        Assert.False(second.HostKey.Generated);
    }

    [Fact]
    public async Task Non_ed25519_host_key_is_refused()
    {
        var sshKeygen = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator)
            .Select(dir => Path.Combine(dir, OperatingSystem.IsWindows() ? "ssh-keygen.exe" : "ssh-keygen"))
            .FirstOrDefault(File.Exists);
        Assert.SkipWhen(sshKeygen is null, "ssh-keygen not found");

        var path = _config.File("ssh_host_ecdsa_key");
        var psi = new ProcessStartInfo(sshKeygen!) { ArgumentList = { "-q", "-t", "ecdsa", "-N", "", "-f", path }, RedirectStandardOutput = true, RedirectStandardError = true };
        using (var process = Process.Start(psi)!)
        {
            await process.WaitForExitAsync(TestContext.Current.CancellationToken);
            Assert.Equal(0, process.ExitCode);
        }

        var ex = Assert.Throws<InvalidOperationException>(() => ServerHostKey.LoadOrCreate(path));
        Assert.Contains("only ssh-ed25519", ex.Message, StringComparison.Ordinal);
    }
}
