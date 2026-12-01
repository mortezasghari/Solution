using System.CommandLine;
using SshAuth.Agent;
using SshAuth.Client.Accounts;

namespace SshAuth.Client.Commands;

/// <summary>
/// <c>sshpoc keys</c>: lists the agent's identities in <c>ssh-add -l</c> format. Exit codes follow
/// ssh-add: 0 keys listed, 1 agent has no keys, 2 no agent reachable. With <c>--server</c> it also marks
/// the keys that are on the account this client authenticates as there (roadmap 5.7).
/// </summary>
internal static class KeysCommand
{
    public static Command Create()
    {
        var server = new ServerArgs(serverOptional: true);
        var auth = new AuthArgs();
        var command = new Command("keys", "List the keys held by ssh-agent (with --server: and which are on your account there)");
        server.AddTo(command);
        auth.AddTo(command);
        command.SetAction((parse, ct) =>
        {
            if (server.ReadOptional(parse) is not { } target)
            {
                return RunAsync(AgentTransports.FromEnvironment(), Console.Out, Console.Error, ct);
            }

            return AccountCommands.AnnotateAgentKeysAsync(target, auth.Read(parse), ClientPaths.ForCurrentUser().SessionsFile, AccountCommands.ConsoleIo(target), TimeProvider.System, ct);
        });
        return command;
    }

    internal static async Task<int> RunAsync(IAgentTransport? transport, TextWriter stdout, TextWriter stderr, CancellationToken cancellationToken)
    {
        if (transport is null)
        {
            await stderr.WriteLineAsync($"no ssh-agent configured: set {AgentTransports.SshAuthSockVariable}");
            return 2;
        }

        IReadOnlyList<AgentIdentity> identities;
        try
        {
            identities = await new AgentClient(transport).ListIdentitiesAsync(cancellationToken);
        }
        catch (AgentUnavailableException ex)
        {
            await stderr.WriteLineAsync(ex.Message);
            return 2;
        }
        catch (AgentException ex)
        {
            await stderr.WriteLineAsync($"ssh-agent error: {ex.Message}");
            return 2;
        }

        if (identities.Count == 0)
        {
            await stdout.WriteLineAsync("The agent has no identities.");
            return 1;
        }

        foreach (var identity in identities)
        {
            await stdout.WriteLineAsync(Format(identity));
        }

        return 0;
    }

    /// <summary><c>bits fingerprint comment (TYPE)</c>, like <c>ssh-add -l</c>.</summary>
    private static string Format(AgentIdentity identity)
    {
        var comment = string.IsNullOrEmpty(identity.Comment) ? "(no comment)" : identity.Comment;
        return identity.PublicKey is { } key
            ? $"{key.KeySizeBits} {key.Fingerprint} {comment} ({DisplayType(key.KeyType)})"
            : $"- {identity.KeyType} {comment} (unsupported: {identity.UnsupportedReason})";
    }

    internal static string DisplayType(string keyType) => keyType switch
    {
        Core.Ssh.SshKeyTypes.Ed25519 => "ED25519",
        Core.Ssh.SshKeyTypes.Rsa => "RSA",
        _ => "ECDSA",
    };
}
