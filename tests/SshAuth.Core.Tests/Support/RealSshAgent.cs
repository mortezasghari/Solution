using System.Diagnostics;
using SshAuth.Agent;

namespace SshAuth.Core.Tests.Support;

/// <summary>
/// A throwaway OpenSSH <c>ssh-agent -D -a &lt;sock&gt;</c> loaded with vector keys via <c>ssh-add</c>.
/// Linux and macOS only (on Windows the agent is a system service; CI covers it separately).
/// </summary>
internal sealed class RealSshAgent : IAsyncDisposable
{
    private readonly Process _process;
    private readonly ShortTempDir _dir;

    private RealSshAgent(Process process, ShortTempDir dir, string socket)
    {
        _process = process;
        _dir = dir;
        Transport = new UnixSocketTransport(socket);
    }

    public UnixSocketTransport Transport { get; }

    /// <summary>Returns null (so the test can skip) when this platform or machine has no OpenSSH agent tools.</summary>
    public static async Task<RealSshAgent?> StartAsync(params string[] vectorKeys)
    {
        var sshAgent = SshTools.Find("ssh-agent");
        var sshAdd = SshTools.Find("ssh-add");
        if (OperatingSystem.IsWindows() || sshAgent is null || sshAdd is null)
        {
            return null;
        }

        var dir = new ShortTempDir();
        var socket = dir.File("agent.sock");
        var psi = new ProcessStartInfo(sshAgent) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-D", "-a", socket })
        {
            psi.ArgumentList.Add(arg);
        }

        var process = Process.Start(psi)!;
        var agent = new RealSshAgent(process, dir, socket);
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (!File.Exists(socket))
            {
                if (process.HasExited || DateTime.UtcNow > deadline)
                {
                    throw new InvalidOperationException($"ssh-agent didn't start: {await process.StandardError.ReadToEndAsync()}");
                }

                await Task.Delay(20);
            }

            foreach (var key in vectorKeys)
            {
                var (exit, output) = await SshTools.RunAsync(sshAdd, ["-q", dir.PrivateKeyCopy(key)], environment: new Dictionary<string, string> { ["SSH_AUTH_SOCK"] = socket });
                if (exit != 0)
                {
                    throw new InvalidOperationException($"ssh-add {key} failed: {output}");
                }
            }

            return agent;
        }
        catch
        {
            await agent.DisposeAsync();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (!_process.HasExited)
        {
            _process.Kill();
            await _process.WaitForExitAsync();
        }

        _process.Dispose();
        _dir.Dispose();
    }
}
