using System.CommandLine;
using SshAuth.Agent;
using SshAuth.Core.Ssh;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>sshpoc sign -n &lt;namespace&gt; [--key &lt;fp&gt; | --key-file &lt;path&gt;] [file]</c>: writes an armored SSHSIG
/// to stdout, the same as <c>ssh-keygen -Y sign</c>, so its output can be checked with
/// <c>ssh-keygen -Y verify</c>. Used by CI to prove signing works inside the native binary.
/// </summary>
internal static class SignCommand
{
    public static Command Create()
    {
        var ns = new Option<string>("--namespace", "-n") { Description = "SSHSIG namespace, e.g. sshpoc-request-v1", Required = true };
        var key = new Option<string?>("--key") { Description = "Agent key to use, by fingerprint (SHA256:…)" };
        var keyFile = new Option<string?>("--key-file") { Description = "Unencrypted OpenSSH private key file instead of the agent" };
        var hash = new Option<string>("--hash") { Description = "sha512 (default) or sha256", DefaultValueFactory = _ => SshSig.HashSha512 };
        var file = new Argument<string?>("file") { Description = "Message file (default: stdin)", Arity = ArgumentArity.ZeroOrOne };
        var command = new Command("sign", "Sign a message as SSHSIG (like ssh-keygen -Y sign)") { ns, key, keyFile, hash, file };

        command.SetAction(async (parse, ct) =>
        {
            var path = parse.GetValue(file);
            byte[] message;
            if (path is null)
            {
                await using var stdin = Console.OpenStandardInput();
                using var buffer = new MemoryStream();
                await stdin.CopyToAsync(buffer, ct);
                message = buffer.ToArray();
            }
            else
            {
                message = await File.ReadAllBytesAsync(path, ct);
            }

            return await RunAsync(
                new SignRequest(parse.GetValue(ns)!, parse.GetValue(key), parse.GetValue(keyFile), parse.GetValue(hash)!, message),
                AgentTransports.FromEnvironment(),
                Console.Out,
                Console.Error,
                ct);
        });
        return command;
    }

    internal sealed record SignRequest(string Namespace, string? KeyFingerprint, string? KeyFile, string HashAlgorithm, byte[] Message);

    internal static async Task<int> RunAsync(SignRequest request, IAgentTransport? transport, TextWriter stdout, TextWriter stderr, CancellationToken cancellationToken)
    {
        if (request.HashAlgorithm is not (SshSig.HashSha256 or SshSig.HashSha512))
        {
            await stderr.WriteLineAsync($"unsupported hash '{request.HashAlgorithm}': use sha512 or sha256");
            return 2;
        }

        if (request.KeyFile is not null && request.KeyFingerprint is not null)
        {
            await stderr.WriteLineAsync("use either --key or --key-file, not both");
            return 2;
        }

        try
        {
            using var fileSigner = request.KeyFile is null ? null : FileKeySigner.Load(request.KeyFile);
            var signer = fileSigner ?? await SelectAgentSignerAsync(transport, request.KeyFingerprint, cancellationToken);
            var container = await signer.SignSshSigAsync(request.Namespace, request.Message, request.HashAlgorithm, cancellationToken);
            await stdout.WriteAsync(container.ToArmored());
            return 0;
        }
        catch (Exception ex) when (ex is KeyFileException or AgentException or SignerException or SelectionException)
        {
            await stderr.WriteLineAsync(ex.Message);
            return 1;
        }
    }

    private static async Task<ISshSigner> SelectAgentSignerAsync(IAgentTransport? transport, string? fingerprint, CancellationToken cancellationToken)
    {
        if (transport is null)
        {
            throw new SelectionException($"no ssh-agent configured (set {AgentTransports.SshAuthSockVariable}), and no --key-file given");
        }

        var client = new AgentClient(transport);
        var usable = (await client.ListIdentitiesAsync(cancellationToken)).Where(i => i.IsSupported).ToList();

        if (fingerprint is not null)
        {
            var match = usable.FirstOrDefault(i => i.PublicKey!.Fingerprint == fingerprint)
                        ?? throw new SelectionException($"key {fingerprint} is not in the agent (see 'sshpoc keys')");
            return client.GetSigner(match);
        }

        return usable.Count switch
        {
            0 => throw new SelectionException("the agent has no usable keys"),
            1 => client.GetSigner(usable[0]),
            _ => throw new SelectionException($"the agent has {usable.Count} keys; choose one with --key <fingerprint> (see 'sshpoc keys')"),
        };
    }

    private sealed class SelectionException(string message) : Exception(message);
}
