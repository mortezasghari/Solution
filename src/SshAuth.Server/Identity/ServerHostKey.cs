using SshAuth.Agent;
using SshAuth.Core.Ssh;
using SshAuth.KeyFile;

namespace SshAuth.Server.Identity;

/// <summary>
/// The server's SSH host key (roadmap 3.2), like sshd's <c>ssh_host_ed25519_key</c>: loaded from
/// disk, or generated on first run with mode 0600 plus a <c>.pub</c> next to it. Only Ed25519 is
/// accepted, because that's the only host key type clients accept (protocol.md §4).
/// </summary>
public sealed class ServerHostKey : IDisposable
{
    private readonly FileKeySigner _signer;

    private ServerHostKey(FileKeySigner signer, string path, bool generated)
    {
        _signer = signer;
        Path = path;
        Generated = generated;
    }

    public SshPublicKey PublicKey => _signer.PublicKey;

    public ISshSigner Signer => _signer;

    public string Path { get; }

    /// <summary>True when this run created the key.</summary>
    public bool Generated { get; }

    public static ServerHostKey LoadOrCreate(string path)
    {
        var generated = false;
        if (!File.Exists(path))
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
            var (privateFile, publicKey) = OpenSshKeyWriter.GenerateEd25519("sshpoc-host");
            OpenSshKeyWriter.WriteNewPrivateFile(path, privateFile);
            File.WriteAllText(path + ".pub", publicKey.ToText("sshpoc-host") + "\n");
            generated = true;
        }

        var signer = FileKeySigner.Load(path); // refuses group/other-readable files, like sshd
        if (signer.PublicKey is not Ed25519PublicKey)
        {
            signer.Dispose();
            throw new InvalidOperationException($"host key '{path}' is {signer.PublicKey.KeyType}; only ssh-ed25519 host keys are supported");
        }

        return new ServerHostKey(signer, path, generated);
    }

    public void Dispose() => _signer.Dispose();
}
