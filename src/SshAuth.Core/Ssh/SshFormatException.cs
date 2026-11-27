namespace SshAuth.Core.Ssh;

/// <summary>Malformed, non-canonical or unsupported SSH-encoded data.</summary>
public sealed class SshFormatException : FormatException
{
    public SshFormatException()
    {
    }

    public SshFormatException(string message)
        : base(message)
    {
    }

    public SshFormatException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
