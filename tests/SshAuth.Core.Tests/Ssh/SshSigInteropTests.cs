using System.Diagnostics;
using SshAuth.Core.Ssh;

namespace SshAuth.Core.Tests.Ssh;

/// <summary>
/// The reverse direction: signatures produced with our encoders must verify with ssh-keygen.
/// Proves the container serializer, the ECDSA P1363→mpint conversion and our public key text form.
/// Skipped where ssh-keygen isn't installed.
/// </summary>
public sealed class SshSigInteropTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("sshpoc-interop-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Theory]
    [Trait("Roadmap", "1.5")]
    [Trait("Roadmap", "1.6")]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public async Task Our_signatures_verify_with_ssh_keygen(string keyName)
    {
        var sshKeygen = FindSshKeygen();
        Assert.SkipWhen(sshKeygen is null, "ssh-keygen not found on PATH");

        using var key = TestKey.Create(keyName);
        const string ns = "sshpoc-request-v1";
        var message = "line1\r\nline2\nbinary\0end"u8.ToArray();

        foreach (var hash in new[] { SshSig.HashSha256, SshSig.HashSha512 })
        {
            var container = key.SignSshSig(message, ns, hash);
            var sigPath = Path.Combine(_dir, $"{keyName}.{hash}.sig");
            var msgPath = Path.Combine(_dir, "message");
            var allowedPath = Path.Combine(_dir, "allowed_signers");
            await File.WriteAllTextAsync(sigPath, container.ToArmored(), TestContext.Current.CancellationToken);
            await File.WriteAllBytesAsync(msgPath, message, TestContext.Current.CancellationToken);
            await File.WriteAllTextAsync(allowedPath, $"tester namespaces=\"{ns}\" {key.PublicKey.ToText()}\n", TestContext.Current.CancellationToken);

            var (exitCode, output) = await RunAsync(sshKeygen!, ["-Y", "verify", "-f", allowedPath, "-I", "tester", "-n", ns, "-s", sigPath], msgPath);

            Assert.True(exitCode == 0, $"ssh-keygen rejected our {keyName}/{hash} signature: {output}");
        }
    }

    [Theory]
    [Trait("Roadmap", "1.3")]
    [MemberData(nameof(TestKey.NameData), MemberType = typeof(TestKey))]
    public async Task Our_fingerprints_match_ssh_keygen(string keyName)
    {
        var sshKeygen = FindSshKeygen();
        Assert.SkipWhen(sshKeygen is null, "ssh-keygen not found on PATH");

        using var key = TestKey.Create(keyName);
        var pubPath = Path.Combine(_dir, $"{keyName}.pub");
        await File.WriteAllTextAsync(pubPath, key.PublicKey.ToText("c") + "\n", TestContext.Current.CancellationToken);

        var (exitCode, output) = await RunAsync(sshKeygen!, ["-l", "-E", "sha256", "-f", pubPath], stdinPath: null);

        Assert.Equal(0, exitCode);
        Assert.Equal(key.PublicKey.Fingerprint, output.Split(' ')[1]);
    }

    private static string? FindSshKeygen()
    {
        var exe = OperatingSystem.IsWindows() ? "ssh-keygen.exe" : "ssh-keygen";
        return (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(dir => Path.Combine(dir, exe))
            .FirstOrDefault(File.Exists);
    }

    private static async Task<(int ExitCode, string Output)> RunAsync(string exe, string[] args, string? stdinPath)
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
}
