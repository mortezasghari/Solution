using System.Text.Json;
using System.Text.Json.Serialization;

namespace SshAuth.Client.Accounts;

/// <summary>One server's entry in <c>sessions.json</c> (protocol.md §7.4).</summary>
/// <param name="Username">With <paramref name="RefreshToken"/>, the password session; both null when there is none.</param>
/// <param name="LastWorkingKey">The agent key that last authenticated to this server, tried first next time (D13).</param>
internal sealed record SessionEntry(string? Username = null, string? RefreshToken = null, string? LastWorkingKey = null)
{
    [JsonIgnore]
    public bool HasPasswordSession => Username is not null && RefreshToken is not null;
}

/// <summary>
/// <c>&lt;config dir&gt;/sessions.json</c>: refresh tokens by canonical authority. The access token
/// is never written; each run starts with a refresh. On Unix the file is mode 0600 and its directory
/// 0700. Every write replaces the whole file through a rename, so a crash never leaves half a file.
/// </summary>
internal sealed class SessionStore(string path)
{
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;

    public string Path { get; } = path;

    public SessionEntry? Get(string authority) => Load().GetValueOrDefault(authority);

    public void Set(string authority, SessionEntry entry)
    {
        var sessions = Load();
        sessions[authority] = entry;
        Save(sessions);
    }

    /// <returns>Whether there was an entry to remove.</returns>
    public bool Remove(string authority)
    {
        var sessions = Load();
        if (!sessions.Remove(authority))
        {
            return false;
        }

        Save(sessions);
        return true;
    }

    /// <summary>
    /// Forgets the password session (<c>sshpoc logout</c>) but keeps <see cref="SessionEntry.LastWorkingKey"/>,
    /// which is no secret. The entry goes away when nothing is left in it.
    /// </summary>
    /// <returns>Whether there was a password session.</returns>
    public bool RemovePasswordSession(string authority)
    {
        var sessions = Load();
        if (!sessions.TryGetValue(authority, out var entry))
        {
            return false;
        }

        if (entry.LastWorkingKey is null)
        {
            sessions.Remove(authority);
        }
        else
        {
            sessions[authority] = entry with { Username = null, RefreshToken = null };
        }

        Save(sessions);
        return entry.HasPasswordSession;
    }

    private SortedDictionary<string, SessionEntry> Load()
    {
        if (!File.Exists(Path))
        {
            return new(StringComparer.Ordinal);
        }

        try
        {
            var sessions = JsonSerializer.Deserialize(File.ReadAllText(Path), SessionJsonContext.Default.SortedDictionaryStringSessionEntry);
            return sessions is null ? new(StringComparer.Ordinal) : new(sessions, StringComparer.Ordinal);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"{Path} is not a valid sessions file ({ex.Message}); delete it to log in again", ex);
        }
    }

    private void Save(SortedDictionary<string, SessionEntry> sessions)
    {
        var directory = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Path))!;
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory); // %APPDATA% is already private to the user
        }
        else
        {
            Directory.CreateDirectory(directory, PrivateDirectory);
        }

        var temp = Path + ".tmp-" + Environment.ProcessId;
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = PrivateFile;
        }

        try
        {
            using (var stream = new FileStream(temp, options))
            {
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(stream.SafeFileHandle, PrivateFile); // in case a stale temp file existed with other bits
                }

                JsonSerializer.Serialize(stream, sessions, SessionJsonContext.Default.SortedDictionaryStringSessionEntry);
                stream.WriteByte((byte)'\n');
            }

            File.Move(temp, Path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = true,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true)]
[JsonSerializable(typeof(SortedDictionary<string, SessionEntry>))]
internal sealed partial class SessionJsonContext : JsonSerializerContext;
