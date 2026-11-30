using System.Text;

namespace SshAuth.Client.Accounts;

/// <summary>Where a password comes from: a hidden terminal prompt or <c>--password-stdin</c>.</summary>
internal interface IPasswordReader
{
    /// <returns>The password, or null if none could be read (the reason was written to stderr).</returns>
    Task<string?> ReadAsync(string prompt, CancellationToken cancellationToken);

    /// <summary>Whether a new password should be typed twice (only when a person is typing it).</summary>
    bool Interactive { get; }
}

/// <summary><c>--password-stdin</c>: the first line of stdin, without its line ending, like <c>docker login --password-stdin</c>.</summary>
internal sealed class StdinPasswordReader(TextReader stdin, TextWriter stderr) : IPasswordReader
{
    public bool Interactive => false;

    public async Task<string?> ReadAsync(string prompt, CancellationToken cancellationToken)
    {
        var line = await stdin.ReadLineAsync(cancellationToken);
        if (string.IsNullOrEmpty(line))
        {
            await stderr.WriteLineAsync("--password-stdin: no password on stdin");
            return null;
        }

        return line;
    }
}

/// <summary>Reads a password from the terminal without echoing it.</summary>
internal sealed class HiddenPasswordReader(Func<ConsoleKeyInfo> readKey, TextWriter stderr) : IPasswordReader
{
    public bool Interactive => true;

    public static IPasswordReader ForConsole(TextWriter stderr) =>
        Console.IsInputRedirected
            ? new NoTerminalPasswordReader(stderr)
            : new HiddenPasswordReader(() => Console.ReadKey(intercept: true), stderr);

    public async Task<string?> ReadAsync(string prompt, CancellationToken cancellationToken)
    {
        await stderr.WriteAsync(prompt);
        var password = ReadHidden(readKey);
        await stderr.WriteLineAsync();
        return password;
    }

    /// <summary>Collects keys until Enter. Backspace deletes; control keys are ignored; nothing is echoed.</summary>
    internal static string ReadHidden(Func<ConsoleKeyInfo> readKey)
    {
        var password = new StringBuilder();
        while (true)
        {
            var key = readKey();
            switch (key.Key)
            {
                case ConsoleKey.Enter:
                    return password.ToString();
                case ConsoleKey.Backspace:
                    if (password.Length > 0)
                    {
                        // Remove a whole surrogate pair, not half of one.
                        var remove = password.Length >= 2 && char.IsLowSurrogate(password[^1]) && char.IsHighSurrogate(password[^2]) ? 2 : 1;
                        password.Length -= remove;
                    }

                    break;
                default:
                    if (key.KeyChar != '\0' && !char.IsControl(key.KeyChar))
                    {
                        password.Append(key.KeyChar);
                    }

                    break;
            }
        }
    }
}

/// <summary>Standard input isn't a terminal and <c>--password-stdin</c> wasn't given.</summary>
internal sealed class NoTerminalPasswordReader(TextWriter stderr) : IPasswordReader
{
    public bool Interactive => false;

    public async Task<string?> ReadAsync(string prompt, CancellationToken cancellationToken)
    {
        await stderr.WriteLineAsync("no terminal to read a password from; use --password-stdin");
        return null;
    }
}
