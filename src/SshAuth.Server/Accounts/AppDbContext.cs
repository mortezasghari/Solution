using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace SshAuth.Server.Accounts;

/// <summary>An account (architecture D11). The username is stored lowercase (<see cref="UsernameRules"/>).</summary>
public sealed class AppUser : IdentityUser
{
    /// <summary>Per-account <c>PasswordAuthentication</c>; turned off only by an SSH-signed request (R3, phase 6).</summary>
    public bool PasswordLoginEnabled { get; set; } = true;
}

/// <summary>
/// A refresh token that has been redeemed. Refresh tokens are single use (§7.1): redeeming one inserts
/// its hash here, and the primary key makes a second redemption, even a concurrent one, fail.
/// Rows can be dropped once the token would have expired anyway.
/// </summary>
public sealed class UsedRefreshToken
{
    /// <summary>SHA-256 of the token string, base64. The token itself is never stored.</summary>
    public required string TokenHash { get; set; }

    public required DateTimeOffset ExpiresAt { get; set; }
}

/// <summary>Identity's tables plus ours (architecture D11). SQLite through EF Core, changed only by migrations.</summary>
public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : IdentityDbContext<AppUser>(options)
{
    public DbSet<UsedRefreshToken> UsedRefreshTokens => Set<UsedRefreshToken>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.Entity<UsedRefreshToken>(token =>
        {
            token.HasKey(t => t.TokenHash);
            // SQLite can't order DateTimeOffset; store UTC ticks so expired rows can be deleted by range.
            token.Property(t => t.ExpiresAt).HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
            token.HasIndex(t => t.ExpiresAt);
        });
    }
}

/// <summary>Lets <c>dotnet ef migrations add</c> build the model without starting the server.</summary>
internal sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<AppDbContext>
{
    public AppDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite("Data Source=design-time.db").Options);
}
