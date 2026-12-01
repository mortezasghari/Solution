using System.Text;
using SshAuth.Core.Protocol;
using SshAuth.Core.Ssh;
using SshAuth.Core.Tests.Vectors;

namespace SshAuth.Core.Tests.Protocol;

/// <summary>Roadmap 5.3: the canonical request (§3.1), its header (§3.2) and the enrollment message (§8), shared by client and server.</summary>
[Trait("Roadmap", "5.3")]
public class SignedRequestTests
{
    private const string EmptyBodySha256 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
    private const string Cert = "6XUITadC8biZ6TH3m8ndRk7P7+4/5fPMa6IufetLdL0";
    private const string Nonce = "AAAAAAAAAAAAAAAAAAAAAA";

    private static string Build(string method = "GET", string authority = "localhost:5001", string target = "/whoami?x=1", long ts = 1764280000, string nonce = Nonce, string body = EmptyBodySha256, string cert = Cert) =>
        SignedRequest.Build(method, authority, target, ts, nonce, body, cert);

    [Fact]
    public void Matches_the_known_answer_vector_byte_for_byte()
    {
        var expected = VectorSet.Read("messages/canonical-request");

        Assert.Equal(expected, SignedRequest.BuildMessage("GET", "localhost:5001", "/whoami?x=1", 1764280000, Nonce, EmptyBodySha256, Cert));
    }

    [Theory]
    [InlineData("ed25519")]
    [InlineData("ecdsa-p256")]
    [InlineData("ecdsa-p384")]
    [InlineData("ecdsa-p521")]
    [InlineData("rsa-2048")]
    [InlineData("rsa-3072")]
    public void Ssh_keygen_signatures_over_the_vector_verify_against_the_built_message(string key)
    {
        var message = SignedRequest.BuildMessage("GET", "localhost:5001", "/whoami?x=1", 1764280000, Nonce, EmptyBodySha256, Cert);
        var publicKey = SshPublicKey.ParseText(VectorSet.ReadText(VectorSet.Key(key).Public));
        foreach (var hash in new[] { SshSig.HashSha256, SshSig.HashSha512 })
        {
            var sig = SshSig.Dearmor(VectorSet.ReadText($"sigs/{key}.canonical-request.{SignedRequest.Namespace}.{hash}.sig"));

            var result = SshSig.Verify(sig, message, SignedRequest.Namespace, publicKey);

            Assert.True(result.IsValid, result.ToString());
        }
    }

    [Fact]
    public void Lines_are_always_lf_without_a_trailing_newline()
    {
        var text = Build();

        Assert.DoesNotContain('\r', text);
        Assert.False(text.EndsWith('\n'));
        Assert.Equal(8, text.Split('\n').Length);
        Assert.Equal("sshpoc-request-v1", text.Split('\n')[0]);
    }

    [Fact]
    public void The_raw_target_is_kept_encoded()
    {
        var text = Build(target: "/a%2Fb/c%20d?q=%41&x=1+2");

        Assert.Equal("/a%2Fb/c%20d?q=%41&x=1+2", text.Split('\n')[3]);
    }

    [Theory]
    [InlineData("LOCALHOST:5001", "localhost:5001")]
    [InlineData("Example.COM", "example.com:443")]
    [InlineData("[::1]:8443", "[::1]:8443")]
    [InlineData("127.0.0.1:5001", "127.0.0.1:5001")]
    public void The_authority_is_lowercased_and_always_has_a_port(string given, string canonical)
    {
        Assert.Equal(canonical, Build(authority: given).Split('\n')[2]);
    }

    [Fact]
    public void The_method_is_uppercased()
    {
        Assert.Equal("POST", Build(method: "post").Split('\n')[1]);
    }

    [Fact]
    public void An_empty_body_hashes_the_empty_string()
    {
        Assert.Equal(EmptyBodySha256, SignedRequest.BodySha256([]));
        Assert.Equal("LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ", SignedRequest.BodySha256("hello"u8));
    }

    [Theory]
    [InlineData("GET\n", "/", Nonce)]
    [InlineData("GET", "/a\nb", Nonce)]
    [InlineData("GET", "/a\rb", Nonce)]
    [InlineData("GET", "/", "AAAA\nAAAA")]
    public void A_line_break_in_any_field_is_refused(string method, string target, string nonce)
    {
        Assert.Throws<ArgumentException>(() => Build(method: method, target: target, nonce: nonce));
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad host:1")]
    [InlineData("host:99999")]
    public void An_invalid_authority_is_refused(string authority)
    {
        Assert.Throws<ArgumentException>(() => Build(authority: authority));
    }

    [Fact]
    public void Every_field_changes_the_message()
    {
        var baseline = Build();
        string[] variants =
        [
            Build(method: "POST"), Build(authority: "localhost:5002"), Build(target: "/whoami?x=2"), Build(ts: 1764280001),
            Build(nonce: "AQAAAAAAAAAAAAAAAAAAAA"), Build(body: "x"), Build(cert: "y"),
        ];

        Assert.All(variants, v => Assert.NotEqual(baseline, v));
        Assert.Equal(variants.Length, variants.Distinct().Count());
    }

    [Fact]
    public void New_nonces_are_16_random_bytes_in_base64url()
    {
        var nonces = Enumerable.Range(0, 50).Select(_ => SignedRequest.NewNonce()).ToList();

        Assert.All(nonces, n => Assert.True(SignedRequest.IsValidNonce(n), n));
        Assert.All(nonces, n => Assert.Equal(22, n.Length));
        Assert.Equal(nonces.Count, nonces.Distinct().Count());
        Assert.False(SignedRequest.IsValidNonce("AAAAAAAAAAAAAAAAAAAAAAAA")); // 18 bytes
        Assert.False(SignedRequest.IsValidNonce("AAAAAAAAAAAAAAAAAAAAA+")); // standard alphabet
        Assert.False(SignedRequest.IsValidNonce(null));
    }

    [Fact]
    public void Header_round_trips()
    {
        var header = new SshSigHeader("SHA256:abc/+d", 1764280000, Nonce, "U1NIU0lH");

        var text = SignedRequest.FormatHeader(header);

        Assert.Equal("""SshSig keyid="SHA256:abc/+d", ts="1764280000", nonce="AAAAAAAAAAAAAAAAAAAAAA", sig="U1NIU0lH" """.TrimEnd(), text);
        Assert.True(SignedRequest.TryParseHeader(text, out var parsed));
        Assert.Equal(header, parsed);
    }

    [Fact]
    public void Header_parameters_may_come_in_any_order_and_the_scheme_in_any_case()
    {
        Assert.True(SignedRequest.TryParseHeader("""sshsig sig="s",nonce="n", ts="5",  keyid="k" """.TrimEnd(), out var parsed));

        Assert.Equal(new SshSigHeader("k", 5, "n", "s"), parsed);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Bearer abc")]
    [InlineData("SshSig")]
    [InlineData("SshSig ")]
    [InlineData("""SshSig keyid="k", ts="1", nonce="n" """)]                           // missing sig
    [InlineData("""SshSig keyid="k", ts="1", nonce="n", sig="s", extra="x" """)]       // unknown parameter
    [InlineData("""SshSig keyid="k", ts="1", nonce="n", sig="s", sig="t" """)]         // duplicate
    [InlineData("""SshSig keyid="k", ts="-1", nonce="n", sig="s" """)]                 // signed ts
    [InlineData("""SshSig keyid="k", ts="+1", nonce="n", sig="s" """)]
    [InlineData("""SshSig keyid="k", ts="1.5", nonce="n", sig="s" """)]
    [InlineData("""SshSig keyid="k", ts="99999999999999999999", nonce="n", sig="s" """)] // overflow
    [InlineData("""SshSig keyid=k, ts="1", nonce="n", sig="s" """)]                    // unquoted
    [InlineData("""SshSig keyid="", ts="1", nonce="n", sig="s" """)]                   // empty
    [InlineData("""SshSig keyid="a\"b", ts="1", nonce="n", sig="s" """)]               // escape
    [InlineData("""SshSigX keyid="k", ts="1", nonce="n", sig="s" """)]
    public void Malformed_headers_are_rejected(string? value)
    {
        Assert.False(SignedRequest.TryParseHeader(value?.TrimEnd(), out _));
    }

    [Theory]
    [InlineData("SshSig", true)]
    [InlineData("sshsig keyid=\"x\"", true)]
    [InlineData("SSHSIG ", true)]
    [InlineData("SshSigX keyid=\"x\"", false)]
    [InlineData("Bearer abc", false)]
    [InlineData("SshSi", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void The_scheme_is_recognised_case_insensitively_and_exactly(string? value, bool expected)
    {
        Assert.Equal(expected, SignedRequest.HasScheme(value));
    }

    [Fact]
    public void Enrollment_message_binds_server_account_key_time_nonce_and_certificate()
    {
        var message = KeyEnrollment.BuildMessage("LOCALHOST:5001", "acct-1", "ssh-ed25519 AAAA", 1764280000, Nonce, Cert);

        Assert.Equal($"sshpoc-enroll-v1\nlocalhost:5001\nacct-1\nssh-ed25519 AAAA\n1764280000\n{Nonce}\n{Cert}", Encoding.UTF8.GetString(message));
        Assert.Throws<ArgumentException>(() => KeyEnrollment.BuildMessage("localhost:5001", "acct\n2", "ssh-ed25519 AAAA", 1, Nonce, Cert));
        Assert.Throws<ArgumentException>(() => KeyEnrollment.BuildMessage("localhost:5001", "", "ssh-ed25519 AAAA", 1, Nonce, Cert));
    }

    [Fact]
    public void Namespaces_are_distinct_per_purpose()
    {
        string[] namespaces = [SignedRequest.Namespace, KeyEnrollment.Namespace, HostProof.Namespace];

        Assert.Equal(namespaces.Length, namespaces.Distinct().Count());
    }
}
