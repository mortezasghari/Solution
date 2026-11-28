namespace SshAuth.Core.Tests.Support;

/// <summary>
/// The test's cancellation token, bounded to a few seconds. Agent I/O has no built-in timeout (a real
/// agent may wait for a hardware touch), so tests bound it themselves: a protocol bug fails fast
/// instead of hanging the run.
/// </summary>
internal static class TestTimeout
{
    public static readonly TimeSpan Limit = TimeSpan.FromSeconds(15);

    public static CancellationToken Token
    {
        get
        {
            var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            cts.CancelAfter(Limit);
            return cts.Token;
        }
    }
}
