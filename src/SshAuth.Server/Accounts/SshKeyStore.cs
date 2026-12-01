using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SshAuth.Core.Ssh;

namespace SshAuth.Server.Accounts;

/// <summary>A key found by fingerprint, with what a signed request needs: its account and its public key.</summary>
public sealed record StoredSshKey(long Id, string UserId, string UserName, SshPublicKey PublicKey, DateTimeOffset? LastUsedAt);

public enum AddSshKeyResult
{
    Added,

    /// <summary>The fingerprint is already on an account, this one or another (R2).</summary>
    FingerprintTaken,
}

/// <summary>
/// The account keys the SshSig handler and the key endpoints use (architecture D11). Backed by the
/// <c>SshKeys</c> table; a file-based <c>authorized_keys</c> store could implement it too.
/// </summary>
public interface ISshKeyStore
{
    Task<StoredSshKey?> FindAsync(string fingerprint, CancellationToken cancellationToken);

    Task<IReadOnlyList<SshKey>> ListAsync(string userId, CancellationToken cancellationToken);

    /// <summary>Adds a key. The unique index decides a race between two accounts adding the same key.</summary>
    Task<(AddSshKeyResult Result, SshKey? Key)> AddAsync(string userId, SshPublicKey key, string comment, CancellationToken cancellationToken);

    /// <returns>Whether the account had that key.</returns>
    Task<bool> RemoveAsync(string userId, string fingerprint, CancellationToken cancellationToken);

    /// <summary>Records a use of the key, at most once per <see cref="EfSshKeyStore.TouchInterval"/>, so signed requests don't each write.</summary>
    Task TouchAsync(StoredSshKey key, CancellationToken cancellationToken);
}

internal sealed class EfSshKeyStore(AppDbContext db, TimeProvider time) : ISshKeyStore
{
    public static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);

    /// <summary>SQLITE_CONSTRAINT_UNIQUE and SQLITE_CONSTRAINT_PRIMARYKEY.</summary>
    private const int UniqueViolation = 2067;
    private const int PrimaryKeyViolation = 1555;

    public async Task<StoredSshKey?> FindAsync(string fingerprint, CancellationToken cancellationToken)
    {
        var row = await db.SshKeys.AsNoTracking()
            .Where(k => k.Fingerprint == fingerprint)
            .Select(k => new { k.Id, k.UserId, k.User!.UserName, k.PublicKeyBlob, k.LastUsedAt })
            .SingleOrDefaultAsync(cancellationToken);
        if (row?.UserName is null)
        {
            return null;
        }

        SshPublicKey key;
        try
        {
            key = SshPublicKey.ParseBlob(row.PublicKeyBlob);
        }
        catch (SshFormatException)
        {
            return null; // only through a corrupted database: every stored blob was parsed before it was added
        }

        // The fingerprint column is only an index; it must describe the blob that will be trusted.
        return key.Fingerprint == fingerprint ? new StoredSshKey(row.Id, row.UserId, row.UserName, key, row.LastUsedAt) : null;
    }

    public async Task<IReadOnlyList<SshKey>> ListAsync(string userId, CancellationToken cancellationToken) =>
        await db.SshKeys.AsNoTracking().Where(k => k.UserId == userId).OrderBy(k => k.Id).ToListAsync(cancellationToken);

    public async Task<(AddSshKeyResult Result, SshKey? Key)> AddAsync(string userId, SshPublicKey key, string comment, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (await db.SshKeys.AnyAsync(k => k.Fingerprint == key.Fingerprint, cancellationToken))
        {
            return (AddSshKeyResult.FingerprintTaken, null); // the common case, without a failed insert in the log
        }

        var row = new SshKey
        {
            UserId = userId,
            Fingerprint = key.Fingerprint,
            KeyType = key.KeyType,
            PublicKeyBlob = key.Blob.ToArray(),
            Comment = comment,
            CreatedAt = time.GetUtcNow(),
        };
        db.SshKeys.Add(row);
        try
        {
            await db.SaveChangesAsync(cancellationToken);
            return (AddSshKeyResult.Added, row);
        }
        catch (DbUpdateException ex) when (ex.InnerException is SqliteException { SqliteExtendedErrorCode: UniqueViolation or PrimaryKeyViolation })
        {
            db.Entry(row).State = EntityState.Detached;
            return (AddSshKeyResult.FingerprintTaken, null);
        }
    }

    public async Task<bool> RemoveAsync(string userId, string fingerprint, CancellationToken cancellationToken) =>
        await db.SshKeys.Where(k => k.UserId == userId && k.Fingerprint == fingerprint).ExecuteDeleteAsync(cancellationToken) > 0;

    public async Task TouchAsync(StoredSshKey key, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(key);
        var now = time.GetUtcNow();
        var due = now - TouchInterval;
        if (key.LastUsedAt is { } last && last > due)
        {
            return; // known recent: no query at all
        }

        // The condition is repeated in the update, so concurrent requests with a stale read still write once.
        await db.SshKeys
            .Where(k => k.Id == key.Id && (k.LastUsedAt == null || k.LastUsedAt <= due))
            .ExecuteUpdateAsync(set => set.SetProperty(k => k.LastUsedAt, now), cancellationToken);
    }
}
