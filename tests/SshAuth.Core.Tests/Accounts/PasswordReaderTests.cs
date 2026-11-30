using SshAuth.Client.Accounts;

namespace SshAuth.Core.Tests.Accounts;

/// <summary>Roadmap 4.6: the hidden password prompt and <c>--password-stdin</c>.</summary>
[Trait("Roadmap", "4.6")]
public sealed class PasswordReaderTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Func<ConsoleKeyInfo> Keys(params ConsoleKeyInfo[] keys)
    {
        var queue = new Queue<ConsoleKeyInfo>(keys);
        return queue.Dequeue;
    }

    private static ConsoleKeyInfo Char(char c) => new(c, ConsoleKey.NoName, false, false, false);

    private static ConsoleKeyInfo[] Typed(string text) => [.. text.Select(Char)];

    private static readonly ConsoleKeyInfo Enter = new('\r', ConsoleKey.Enter, false, false, false);
    private static readonly ConsoleKeyInfo Backspace = new('\b', ConsoleKey.Backspace, false, false, false);

    [Fact]
    public void Hidden_input_collects_characters_until_enter()
    {
        Assert.Equal("pa ss wörd", HiddenPasswordReader.ReadHidden(Keys([.. Typed("pa ss wörd"), Enter])));
    }

    [Fact]
    public void Backspace_deletes_and_is_harmless_on_empty_input()
    {
        Assert.Equal("ac", HiddenPasswordReader.ReadHidden(Keys([Backspace, .. Typed("ab"), Backspace, Char('c'), Enter])));
    }

    [Fact]
    public void Backspace_removes_a_whole_surrogate_pair()
    {
        Assert.Equal("a", HiddenPasswordReader.ReadHidden(Keys([.. Typed("a🔑"), Backspace, Enter])));
    }

    [Fact]
    public void Control_keys_are_ignored()
    {
        var tab = new ConsoleKeyInfo('\t', ConsoleKey.Tab, false, false, false);
        var arrow = new ConsoleKeyInfo('\0', ConsoleKey.LeftArrow, false, false, false);

        Assert.Equal("ab", HiddenPasswordReader.ReadHidden(Keys([Char('a'), tab, arrow, Char('b'), Enter])));
    }

    [Fact]
    public async Task The_hidden_prompt_never_echoes_the_password()
    {
        var stderr = new StringWriter();
        var reader = new HiddenPasswordReader(Keys([.. Typed("s3cret-password"), Enter]), stderr);

        Assert.Equal("s3cret-password", await reader.ReadAsync("Password: ", Ct));
        Assert.True(reader.Interactive);
        Assert.Equal("Password: " + Environment.NewLine, stderr.ToString());
    }

    [Theory]
    [InlineData("correct horse battery\n", "correct horse battery")]
    [InlineData("correct horse battery\r\n", "correct horse battery")]
    [InlineData("correct horse battery", "correct horse battery")]
    [InlineData("  spaces kept  \n", "  spaces kept  ")]
    [InlineData("first line\nsecond line\n", "first line")]
    public async Task Password_stdin_reads_exactly_one_line(string stdin, string expected)
    {
        var reader = new StdinPasswordReader(new StringReader(stdin), new StringWriter());

        Assert.Equal(expected, await reader.ReadAsync("ignored", Ct));
        Assert.False(reader.Interactive); // so register doesn't ask to retype
    }

    [Theory]
    [InlineData("")]
    [InlineData("\n")]
    public async Task Password_stdin_with_no_password_fails(string stdin)
    {
        var stderr = new StringWriter();

        Assert.Null(await new StdinPasswordReader(new StringReader(stdin), stderr).ReadAsync("ignored", Ct));
        Assert.Contains("--password-stdin", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_a_terminal_the_user_is_pointed_at_password_stdin()
    {
        var stderr = new StringWriter();

        Assert.Null(await new NoTerminalPasswordReader(stderr).ReadAsync("Password: ", Ct));
        Assert.Contains("--password-stdin", stderr.ToString(), StringComparison.Ordinal);
    }
}
