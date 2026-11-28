namespace SshAuth.Agent;

/// <summary>Base type for everything that can go wrong talking to an ssh-agent.</summary>
public abstract class AgentException : Exception
{
    protected AgentException()
    {
    }

    protected AgentException(string message)
        : base(message)
    {
    }

    protected AgentException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>No agent is configured or it can't be reached.</summary>
public sealed class AgentUnavailableException : AgentException
{
    public AgentUnavailableException()
    {
    }

    public AgentUnavailableException(string message)
        : base(message)
    {
    }

    public AgentUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The agent answered with a failure: key not loaded, signing refused (e.g. confirmation declined).</summary>
public sealed class AgentFailureException : AgentException
{
    public AgentFailureException()
    {
    }

    public AgentFailureException(string message)
        : base(message)
    {
    }

    public AgentFailureException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The agent sent something that doesn't follow the protocol.</summary>
public sealed class AgentProtocolException : AgentException
{
    public AgentProtocolException()
    {
    }

    public AgentProtocolException(string message)
        : base(message)
    {
    }

    public AgentProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
