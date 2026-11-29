using SshAuth.Core.Protocol;

namespace SshAuth.Core.Tests.Protocol;

/// <summary>
/// Roadmap 3.4: the canonical authority that keys <c>known_hosts</c> and every signed message, so
/// spellings of the same server match and different ports never do.
/// </summary>
[Trait("Roadmap", "3.4")]
public class AuthorityTests
{
    [Theory]
    [InlineData("https://localhost:5001", "localhost:5001")]
    [InlineData("https://LOCALHOST:5001/", "localhost:5001")]
    [InlineData("https://Example.COM/", "example.com:443")]
    [InlineData("https://example.com:443/path?q=1", "example.com:443")]
    [InlineData("https://127.0.0.1:5001", "127.0.0.1:5001")]
    [InlineData("https://[::1]:5001", "[::1]:5001")]
    [InlineData("https://[2001:DB8::1]/", "[2001:db8::1]:443")]
    [InlineData("https://xn--bcher-kva.example/", "xn--bcher-kva.example:443")]
    public void From_uri(string uri, string expected)
    {
        Assert.Equal(expected, Authority.FromUri(new Uri(uri)));
    }

    [Theory]
    [InlineData("http://example.com/")]
    [InlineData("ftp://example.com/")]
    public void Only_https(string uri)
    {
        Assert.Throws<ArgumentException>(() => Authority.FromUri(new Uri(uri)));
    }

    [Fact]
    public void Relative_uri_is_rejected()
    {
        Assert.Throws<ArgumentException>(() => Authority.FromUri(new Uri("/x", UriKind.Relative)));
    }

    [Fact]
    public void Different_ports_are_different_authorities()
    {
        Assert.NotEqual(Authority.FromUri(new Uri("https://example.com:5001")), Authority.FromUri(new Uri("https://example.com:5002")));
        Assert.NotEqual(Authority.FromUri(new Uri("https://example.com")), Authority.FromUri(new Uri("https://example.com:8443")));
    }

    [Theory]
    [InlineData("example.com", "example.com:443")]
    [InlineData("EXAMPLE.com:8443", "example.com:8443")]
    [InlineData("127.0.0.1:5001", "127.0.0.1:5001")]
    [InlineData("[::1]:5001", "[::1]:5001")]
    [InlineData("[::1]", "[::1]:443")]
    [InlineData("example.com.:443", "example.com:443")]
    public void Host_header(string header, string expected)
    {
        Assert.True(Authority.TryParseHostHeader(header, out var authority));
        Assert.Equal(expected, authority);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(":443")]
    [InlineData("example.com:")]
    [InlineData("example.com:0")]
    [InlineData("example.com:65536")]
    [InlineData("example.com:+80")]
    [InlineData("example.com:80:80")]
    [InlineData("::1")]               // unbracketed IPv6
    [InlineData("[::1")]
    [InlineData("[example.com]:443")]
    [InlineData("[fe80::1%eth0]:443")] // zone ids are machine-local
    [InlineData("exa mple.com")]
    [InlineData("bücher.example")]    // must be punycode
    [InlineData("a..b")]
    [InlineData(".example.com")]
    public void Invalid_host_headers_are_rejected(string? header)
    {
        Assert.False(Authority.TryParseHostHeader(header, out _));
    }
}
