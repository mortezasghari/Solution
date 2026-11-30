using System.CommandLine;
using System.Net.Http.Json;
using SshAuth.Client.Trust;
using SshAuth.Contracts;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>sshpoc connect [--server URL] [--known-hosts FILE] [--accept-new]</c> (roadmap 3.6): runs the
/// host proof, pins the certificate, and checks the pin with a request over it.
/// Exit codes: 0 verified, 1 host verification failed or declined, 2 the server couldn't be reached.
/// </summary>
internal static class ConnectCommand
{
    public static Command Create()
    {
        var args = new ServerArgs();
        var command = new Command("connect", "Verify the server's SSH host key and pin its TLS certificate");
        args.AddTo(command);
        command.SetAction(async (parse, ct) =>
        {
            var target = args.Read(parse);
            return await RunAsync(target, ServerArgs.ConsolePromptFor(target), Console.Out, Console.Error, ct);
        });
        return command;
    }

    internal static Task<int> RunAsync(ServerTarget target, IHostKeyPrompt prompt, TextWriter stdout, TextWriter stderr, CancellationToken cancellationToken) =>
        ServerArgs.RunPinnedAsync(target, prompt, stderr, async pinned =>
        {
            // Prove the pin works: a normal request over a connection that accepts only the proven certificate.
            var health = await pinned.Http.GetFromJsonAsync("health", ContractsJsonContext.Default.HealthResponse, cancellationToken);
            if (health?.TlsCertSha256 != pinned.Pin.CertSha256)
            {
                await stderr.WriteLineAsync("the server's /health reports a different certificate than the one pinned");
                return 1;
            }

            await stdout.WriteLineAsync($"Connected to {pinned.Pin.Authority}");
            await stdout.WriteLineAsync($"Host key: {pinned.Pin.HostKey.Fingerprint} ({ServerArgs.KeyLabel(pinned.Pin.HostKey)})");
            await stdout.WriteLineAsync($"TLS certificate pinned: SHA256:{pinned.Pin.CertSha256}");
            return 0;
        }, cancellationToken);
}
