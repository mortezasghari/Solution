using System.CommandLine;
using SshAuth.Client.Commands;

var root = new RootCommand("sshpoc: SSH-key authenticated client (proof of concept)")
{
    KeysCommand.Create(),
    SignCommand.Create(),
    ConnectCommand.Create(),
    SelfTestCommand.Create(),
    ProbeTlsCommand.Create(),
};

foreach (var command in AccountCommands.Create())
{
    root.Subcommands.Add(command);
}

return await root.Parse(args).InvokeAsync();
