namespace SshAuth.Agent;

public enum ClientPlatform
{
    Linux,
    MacOS,
    Windows,
}

/// <summary>
/// Where the client finds keys and keeps its own files on each OS (architecture.md, platform table).
/// Resolved from explicit inputs so every platform's rules can be tested on any platform.
/// </summary>
public sealed class ClientPaths
{
    public const string AppDirectoryName = "sshpoc";

    private static readonly string[] DefaultKeyNames = ["id_ed25519", "id_ecdsa", "id_rsa"];

    private ClientPaths(ClientPlatform platform, string keyDirectory, string configDirectory)
    {
        Platform = platform;
        KeyDirectory = keyDirectory;
        ConfigDirectory = configDirectory;
        var separator = Separator(platform);
        KnownHostsFile = configDirectory + separator + "known_hosts";
        SessionsFile = configDirectory + separator + "sessions.json";
        DefaultKeyFiles = [.. DefaultKeyNames.Select(name => keyDirectory + separator + name)];
    }

    public ClientPlatform Platform { get; }

    /// <summary><c>~/.ssh</c>, or <c>%USERPROFILE%\.ssh</c> on Windows.</summary>
    public string KeyDirectory { get; }

    /// <summary>The client's own directory: XDG config dir on Linux, <c>~/.config</c> on macOS, <c>%APPDATA%</c> on Windows.</summary>
    public string ConfigDirectory { get; }

    public string KnownHostsFile { get; }

    public string SessionsFile { get; }

    /// <summary>Key files tried by default, in OpenSSH's preference order.</summary>
    public IReadOnlyList<string> DefaultKeyFiles { get; }

    public static ClientPlatform CurrentPlatform =>
        OperatingSystem.IsWindows() ? ClientPlatform.Windows
        : OperatingSystem.IsMacOS() ? ClientPlatform.MacOS
        : ClientPlatform.Linux;

    public static ClientPaths ForCurrentUser() =>
        Resolve(CurrentPlatform, Environment.GetEnvironmentVariable, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));

    /// <param name="platform">The OS whose rules apply.</param>
    /// <param name="environment">Environment variable lookup (<c>XDG_CONFIG_HOME</c>, <c>APPDATA</c>).</param>
    /// <param name="userHome">The user's home or profile directory.</param>
    public static ClientPaths Resolve(ClientPlatform platform, Func<string, string?> environment, string userHome)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentException.ThrowIfNullOrEmpty(userHome);
        var sep = Separator(platform);
        var home = userHome.TrimEnd('/', '\\');
        var keyDirectory = home + sep + ".ssh";

        var configDirectory = platform switch
        {
            ClientPlatform.Windows => (NonEmpty(environment("APPDATA"))?.TrimEnd('\\', '/') ?? home + @"\AppData\Roaming") + sep + AppDirectoryName,
            // XDG requires an absolute path; a relative value is ignored.
            ClientPlatform.Linux when NonEmpty(environment("XDG_CONFIG_HOME")) is { } xdg && xdg.StartsWith('/') => xdg.TrimEnd('/') + sep + AppDirectoryName,
            _ => home + sep + ".config" + sep + AppDirectoryName,
        };

        return new ClientPaths(platform, keyDirectory, configDirectory);
    }

    private static char Separator(ClientPlatform platform) => platform == ClientPlatform.Windows ? '\\' : '/';

    private static string? NonEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
