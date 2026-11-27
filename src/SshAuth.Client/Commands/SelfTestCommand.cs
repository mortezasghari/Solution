using System.CommandLine;
using System.Runtime.InteropServices;
using SshAuth.Core.Diagnostics;

namespace SshAuth.Client.Commands;

/// <summary><c>sshpoc selftest</c>: runs every crypto primitive on this OS/RID. Exit code 1 on any failure.</summary>
internal static class SelfTestCommand
{
    public static Command Create()
    {
        var command = new Command("selftest", "Check that every crypto primitive works on this platform");
        command.SetAction(_ => Run());
        return command;
    }

    private static int Run()
    {
        Console.WriteLine($"platform: {RuntimeInformation.OSDescription} ({RuntimeInformation.RuntimeIdentifier})");
        Console.WriteLine($"runtime:  {RuntimeInformation.FrameworkDescription}, dynamic code: {System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported}");

        var results = CryptoSelfTest.Run();
        foreach (var r in results)
        {
            var status = r.Status switch
            {
                SelfTestStatus.Pass => "PASS",
                SelfTestStatus.Fail => "FAIL",
                _ => "N/A ",
            };
            Console.WriteLine(r.Detail is null ? $"  [{status}] {r.Name}" : $"  [{status}] {r.Name}: {r.Detail}");
        }

        return results.Any(r => r.Status == SelfTestStatus.Fail) ? 1 : 0;
    }
}
