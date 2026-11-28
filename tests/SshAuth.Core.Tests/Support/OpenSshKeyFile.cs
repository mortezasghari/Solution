using SshAuth.Core.Ssh;

namespace SshAuth.Core.Tests.Support;

/// <summary>
/// Decodes an <c>openssh-key-v1</c> file into editable parts and re-encodes it, so tests can build
/// precisely corrupted key files (wrong cipher, bad check bytes, swapped public key, ...).
/// </summary>
internal sealed class OpenSshKeyFile
{
    public string Cipher { get; set; } = "none";

    public string Kdf { get; set; } = "none";

    public byte[] KdfOptions { get; set; } = [];

    public uint KeyCount { get; set; } = 1;

    public byte[] PublicBlob { get; set; } = [];

    public uint Check1 { get; set; }

    public uint Check2 { get; set; }

    public string Type { get; set; } = "";

    /// <summary>Raw contents of each type-specific field (strings and mpints alike).</summary>
    public List<byte[]> Fields { get; } = [];

    public byte[] Comment { get; set; } = [];

    /// <summary>Null means "standard 1, 2, 3, ... padding to 8 bytes".</summary>
    public byte[]? Padding { get; set; }

    public static OpenSshKeyFile Parse(string armored)
    {
        var lines = armored.Trim().Split('\n').Select(l => l.Trim()).ToArray();
        var data = Convert.FromBase64String(string.Concat(lines[1..^1]));
        var reader = new SshReader(data);
        reader.ReadRaw(15);
        var file = new OpenSshKeyFile
        {
            Cipher = reader.ReadUtf8(),
            Kdf = reader.ReadUtf8(),
            KdfOptions = reader.ReadString().ToArray(),
            KeyCount = reader.ReadUInt32(),
            PublicBlob = reader.ReadString().ToArray(),
        };

        var priv = new SshReader(reader.ReadString());
        file.Check1 = priv.ReadUInt32();
        file.Check2 = priv.ReadUInt32();
        file.Type = priv.ReadUtf8();
        var fieldCount = file.Type switch
        {
            SshKeyTypes.Ed25519 => 2,
            SshKeyTypes.Rsa => 6,
            _ => 3,
        };
        for (var i = 0; i < fieldCount; i++)
        {
            file.Fields.Add(priv.ReadString().ToArray());
        }

        file.Comment = priv.ReadString().ToArray();
        file.Padding = priv.ReadRaw(priv.Remaining).ToArray();
        return file;
    }

    public string ToArmored()
    {
        var priv = new SshWriter().WriteUInt32(Check1).WriteUInt32(Check2).WriteUtf8(Type);
        foreach (var field in Fields)
        {
            priv.WriteString(field);
        }

        priv.WriteString(Comment);
        if (Padding is null)
        {
            for (byte i = 1; priv.Length % 8 != 0; i++)
            {
                priv.WriteByte(i);
            }
        }
        else
        {
            priv.WriteRaw(Padding);
        }

        var blob = new SshWriter()
            .WriteRaw("openssh-key-v1\0"u8)
            .WriteUtf8(Cipher)
            .WriteUtf8(Kdf)
            .WriteString(KdfOptions)
            .WriteUInt32(KeyCount)
            .WriteString(PublicBlob)
            .WriteString(priv.ToArray())
            .ToArray();

        var base64 = Convert.ToBase64String(blob);
        var body = string.Join('\n', Enumerable.Range(0, (base64.Length + 69) / 70).Select(i => base64.Substring(i * 70, Math.Min(70, base64.Length - (i * 70)))));
        return $"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n";
    }
}
