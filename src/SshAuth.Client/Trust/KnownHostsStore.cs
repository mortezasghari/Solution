using SshAuth.Core.Ssh;

namespace SshAuth.Client.Trust;

internal enum HostKeyStatus
{
    /// <summary>No entry for this authority.</summary>
    Unknown,

    /// <summary>An entry for this authority holds exactly this key.</summary>
    Match,

    /// <summary>The authority is known with a different key: possible man-in-the-middle.</summary>
    Mismatch,
}

internal sealed record KnownHostEntry(string Authority, SshPublicKey Key, int LineNumber);

internal sealed record HostKeyCheck(HostKeyStatus Status, IReadOnlyList<KnownHostEntry> KnownEntries);

/// <summary>
/// <c>known_hosts</c> for sshpoc servers (protocol.md §4): one <c>&lt;authority&gt; &lt;type&gt; &lt;base64&gt; [comment]</c>
/// line per key. The authority is canonical (always with a port), so ports are distinct hosts.
/// Comments, blank lines and lines we can't parse are kept untouched, as OpenSSH does.
/// </summary>
internal sealed class KnownHostsStore(string path)
{
    public string Path { get; } = path;

    public IReadOnlyList<KnownHostEntry> Entries()
    {
        if (!File.Exists(Path))
        {
            return [];
        }

        var entries = new List<KnownHostEntry>();
        var lineNumber = 0;
        foreach (var raw in File.ReadLines(Path))
        {
            lineNumber++;
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 && SshPublicKey.TryParseText(parts[1], out var key, out _))
            {
                entries.Add(new KnownHostEntry(parts[0], key!, lineNumber));
            }
        }

        return entries;
    }

    public HostKeyCheck Check(string authority, SshPublicKey presented)
    {
        var known = Entries().Where(e => e.Authority == authority).ToList();
        var status = known.Count == 0 ? HostKeyStatus.Unknown
            : known.Any(e => e.Key == presented) ? HostKeyStatus.Match
            : HostKeyStatus.Mismatch;
        return new HostKeyCheck(status, known);
    }

    /// <summary>Appends an entry, creating the file and its directory if needed.</summary>
    public void Add(string authority, SshPublicKey key)
    {
        if (authority.Any(char.IsWhiteSpace) || authority.Length == 0)
        {
            throw new ArgumentException($"invalid authority '{authority}'", nameof(authority));
        }

        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Path))!);
        var prefix = File.Exists(Path) && !EndsWithNewline(Path) ? "\n" : string.Empty;
        File.AppendAllText(Path, $"{prefix}{authority} {key.ToText()}\n");
    }

    private static bool EndsWithNewline(string file)
    {
        using var stream = File.OpenRead(file);
        if (stream.Length == 0)
        {
            return true;
        }

        stream.Seek(-1, SeekOrigin.End);
        return stream.ReadByte() == '\n';
    }
}
