using System.Diagnostics;

namespace SshAuth.Core.Tests.Support;

/// <summary>Finds and runs the OpenSSH command-line tools. Tests that need them skip when they're missing.</summary>
internal static class SshTools
{
    public static string? Find(string tool)
    {
        var exe = OperatingSystem.IsWindows() ? tool + ".exe" : tool;
        return (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(dir => Path.Combine(dir, exe))
            .FirstOrDefault(File.Exists);
    }

    public static async Task<(int ExitCode, string Output)> RunAsync(
        string exe,
        IEnumerable<string> args,
        string? stdinPath = null,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardInput = stdinPath is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var (key, value) in environment ?? new Dictionary<string, string>())
        {
            psi.Environment[key] = value;
        }

        using var process = Process.Start(psi)!;
        if (stdinPath is not null)
        {
            await using (var stdin = File.OpenRead(stdinPath))
            {
                await stdin.CopyToAsync(process.StandardInput.BaseStream);
            }

            process.StandardInput.Close();
        }

        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, (await stdout + await stderr).Trim());
    }

    /// <summary>Runs <c>ssh-keygen -Y verify</c> for an armored SSHSIG; returns null when ssh-keygen is missing.</summary>
    public static async Task<(int ExitCode, string Output)?> VerifyWithSshKeygenAsync(string dir, string publicKeyText, string ns, byte[] message, string armoredSignature)
    {
        var sshKeygen = Find("ssh-keygen");
        if (sshKeygen is null)
        {
            return null;
        }

        var id = Guid.NewGuid().ToString("N");
        var sig = Path.Combine(dir, id + ".sig");
        var msg = Path.Combine(dir, id + ".msg");
        var allowed = Path.Combine(dir, id + ".allowed");
        await File.WriteAllTextAsync(sig, armoredSignature);
        await File.WriteAllBytesAsync(msg, message);
        await File.WriteAllTextAsync(allowed, $"tester namespaces=\"{ns}\" {publicKeyText}\n");
        return await RunAsync(sshKeygen, ["-Y", "verify", "-f", allowed, "-I", "tester", "-n", ns, "-s", sig], msg);
    }
}
