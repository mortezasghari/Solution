using System.CommandLine;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using SshAuth.Core.Diagnostics;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>sshpoc selftest [--require-aot]</c>: runs every crypto primitive on this OS/RID. Exit code 1 on
/// any failure, or when <c>--require-aot</c> is given and the binary isn't Native AOT (CI uses this
/// to prove roadmap item 0.4).
/// </summary>
internal static class SelfTestCommand
{
    public static Command Create()
    {
        var requireAot = new Option<bool>("--require-aot") { Description = "Fail unless running as a Native AOT binary" };
        var command = new Command("selftest", "Check that every crypto primitive works on this platform") { requireAot };
        command.SetAction(parse => Run(parse.GetValue(requireAot)));
        return command;
    }

    private static int Run(bool requireAot)
    {
        var isNativeAot = IsNativeAot();
        Console.WriteLine($"platform: {RuntimeInformation.OSDescription} ({RuntimeInformation.RuntimeIdentifier})");
        Console.WriteLine($"runtime:  {RuntimeInformation.FrameworkDescription}, native AOT: {isNativeAot}");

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

        if (requireAot && !isNativeAot)
        {
            Console.Error.WriteLine("error: --require-aot given, but this binary runs with dynamic code (JIT), not Native AOT");
            return 1;
        }

        return results.Any(r => r.Status == SelfTestStatus.Fail) ? 1 : 0;
    }

    /// <summary>
    /// <c>RuntimeFeature.IsDynamicCodeSupported</c> alone isn't enough: with <c>PublishAot=true</c> the SDK
    /// also sets that feature switch to false for normal JIT builds (to surface AOT issues early).
    /// A Native AOT binary additionally has no managed entry assembly (<c>sshpoc.dll</c>) beside it.
    /// </summary>
    private static bool IsNativeAot()
    {
        var entryAssembly = Path.Combine(AppContext.BaseDirectory, typeof(SelfTestCommand).Assembly.GetName().Name + ".dll");
        return !RuntimeFeature.IsDynamicCodeSupported && !File.Exists(entryAssembly);
    }
}
