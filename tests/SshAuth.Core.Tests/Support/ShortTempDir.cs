using System.Security.Cryptography;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Support;

/// <summary>
/// A temp directory with a short path: Unix socket paths are limited to 108 bytes (Linux) and 104
/// (macOS), which per-user temp dirs can exceed. Also hands out private-key copies with mode 0600.
/// </summary>
internal sealed class ShortTempDir : IDisposable
{
    public ShortTempDir()
    {
        var root = OperatingSystem.IsWindows() ? System.IO.Path.GetTempPath() : "/tmp";
        Path = System.IO.Path.Combine(root, "sshpoc-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4)));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string File(string name) => System.IO.Path.Combine(Path, name);

    /// <summary>Copies a committed vector private key here with owner-only permissions, as OpenSSH requires.</summary>
    public string PrivateKeyCopy(string keyName)
    {
        var target = File(keyName);
        System.IO.File.Copy(System.IO.Path.Combine(VectorSet.Root, VectorSet.Key(keyName).Private), target, overwrite: true);
        if (!OperatingSystem.IsWindows())
        {
            System.IO.File.SetUnixFileMode(target, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return target;
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (IOException)
        {
            // An agent may still hold its socket for a moment; leaving a tiny temp dir is harmless.
        }
    }
}
