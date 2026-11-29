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

return await root.Parse(args).InvokeAsync();
