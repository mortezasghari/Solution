using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace SshAuth.Server.Accounts;

/// <summary>The claims both authentication methods produce (architecture D12).</summary>
internal static class AuthClaims
{
    /// <summary>Authentication method, after RFC 8176.</summary>
    public const string Method = "amr";
    public const string Password = "pwd";
    public const string SshKey = "sshkey";
    public const string KeyFingerprint = "ssh_key_fingerprint";

    /// <summary>
    /// Identity's principal (id, name, security stamp) plus <c>amr=pwd</c>. Used only for bearer tokens,
    /// which a password login or a refresh of one issues; SSH-signed requests build their own principal.
    /// </summary>
    internal sealed class PasswordPrincipalFactory(UserManager<AppUser> users, IOptions<IdentityOptions> options)
        : UserClaimsPrincipalFactory<AppUser>(users, options)
    {
        protected override async Task<ClaimsIdentity> GenerateClaimsAsync(AppUser user)
        {
            var identity = await base.GenerateClaimsAsync(user);
            identity.AddClaim(new Claim(Method, Password));
            return identity;
        }
    }
}
