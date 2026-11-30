using Microsoft.AspNetCore.Identity;

namespace SshAuth.Server.Accounts;

/// <summary>
/// Usernames (architecture D10): 3 to 32 characters from <c>[a-z0-9._-]</c>, starting with a letter or
/// digit so a name can't be mistaken for a command-line option. Names are compared case-insensitively
/// by storing them lowercase: <c>Alice</c> registers and logs in as <c>alice</c>.
/// </summary>
internal static class UsernameRules
{
    public const int MinLength = 3;
    public const int MaxLength = 32;
    public const string AllowedCharacters = "abcdefghijklmnopqrstuvwxyz0123456789._-";

    /// <summary>The stored form of a name as typed. Non-ASCII stays non-ASCII, so it is still rejected.</summary>
    public static string Normalize(string? username) => (username ?? string.Empty).Trim().ToLowerInvariant();

    /// <summary>Adds the length and first-character rules; Identity's own validator checks the alphabet and uniqueness.</summary>
    internal sealed class Validator : IUserValidator<AppUser>
    {
        public Task<IdentityResult> ValidateAsync(UserManager<AppUser> manager, AppUser user)
        {
            var name = user.UserName ?? string.Empty;
            if (name.Length is < MinLength or > MaxLength)
            {
                return Task.FromResult(IdentityResult.Failed(new IdentityError { Code = "InvalidUserNameLength", Description = $"Username must be {MinLength} to {MaxLength} characters." }));
            }

            if (!char.IsAsciiLetterOrDigit(name[0]))
            {
                return Task.FromResult(IdentityResult.Failed(new IdentityError { Code = "InvalidUserNameStart", Description = "Username must start with a letter or digit." }));
            }

            return Task.FromResult(IdentityResult.Success);
        }
    }
}
