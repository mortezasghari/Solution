using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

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

/// <summary>
/// An SSH public key on an account (architecture D11), like a line in <c>authorized_keys</c>. The
/// fingerprint is unique across all accounts (R2); the blob is what signatures are checked against.
/// </summary>
public sealed class SshKey
{
    public long Id { get; set; }

    public required string UserId { get; set; }

    public AppUser? User { get; set; }

    /// <summary><c>SHA256:…</c> of <see cref="PublicKeyBlob"/>.</summary>
    public required string Fingerprint { get; set; }

    public required string KeyType { get; set; }

    /// <summary>The wire blob (protocol.md §1.1), compared byte for byte (§1.3 rule 3).</summary>
    public required byte[] PublicKeyBlob { get; set; }

    public required string Comment { get; set; }

    public required DateTimeOffset CreatedAt { get; set; }

    /// <summary>Updated at most once a minute per key (<see cref="ISshKeyStore.TouchAsync"/>).</summary>
    public DateTimeOffset? LastUsedAt { get; set; }
}

/// <summary>Identity's tables plus ours (architecture D11). SQLite through EF Core, changed only by migrations.</summary>
public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : IdentityDbContext<AppUser>(options)
{
    public const int MaxCommentLength = 256;

    public DbSet<UsedRefreshToken> UsedRefreshTokens => Set<UsedRefreshToken>();

    public DbSet<SshKey> SshKeys => Set<SshKey>();

    /// <summary>SQLite can't compare DateTimeOffset values; stored as UTC ticks they sort and filter correctly.</summary>
    private static readonly ValueConverter<DateTimeOffset, long> UtcTicks = new(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.Entity<UsedRefreshToken>(token =>
        {
            token.HasKey(t => t.TokenHash);
            token.Property(t => t.ExpiresAt).HasConversion(UtcTicks);
            token.HasIndex(t => t.ExpiresAt);
        });
        builder.Entity<SshKey>(key =>
        {
            key.HasIndex(k => k.Fingerprint).IsUnique(); // R2, and the lookup on every signed request
            key.HasIndex(k => k.UserId);
            key.HasOne(k => k.User).WithMany().HasForeignKey(k => k.UserId).OnDelete(DeleteBehavior.Cascade);
            key.Property(k => k.Fingerprint).HasMaxLength(64);
            key.Property(k => k.KeyType).HasMaxLength(64);
            key.Property(k => k.Comment).HasMaxLength(MaxCommentLength);
            key.Property(k => k.CreatedAt).HasConversion(UtcTicks);
            key.Property(k => k.LastUsedAt).HasConversion(UtcTicks); // EF passes nulls through
        });
    }
}

/// <summary>Lets <c>dotnet ef migrations add</c> build the model without starting the server.</summary>
internal sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<AppDbContext>
{
    public AppDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite("Data Source=design-time.db").Options);
}
