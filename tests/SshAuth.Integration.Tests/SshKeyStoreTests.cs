using Microsoft.EntityFrameworkCore;
using SshAuth.Server.Accounts;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 5.1: the <c>SshKeys</c> table and <see cref="ISshKeyStore"/>, on a real SQLite file.</summary>
[Trait("Roadmap", "5.1")]
public sealed class SshKeyStoreTests : IDisposable
{
    private readonly TempConfig _config = new();
    private readonly ManualClock _clock = new();

    public SshKeyStoreTests()
    {
        using var db = NewContext();
        db.Database.Migrate();
        db.Users.AddRange(
            new AppUser { Id = "alice-id", UserName = "alice", NormalizedUserName = "ALICE" },
            new AppUser { Id = "bob-id", UserName = "bob", NormalizedUserName = "BOB" });
        db.SaveChanges();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private AppDbContext NewContext() =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={_config.File("keys.db")}").Options);

    private async Task<T> WithStoreAsync<T>(Func<ISshKeyStore, Task<T>> action)
    {
        await using var db = NewContext();
        return await action(new EfSshKeyStore(db, _clock));
    }

    [Fact]
    public async Task Add_find_list_and_remove()
    {
        using var key = TestSigners.Ed25519();

        var (result, added) = await WithStoreAsync(s => s.AddAsync("alice-id", key.PublicKey, "laptop", Ct));

        Assert.Equal(AddSshKeyResult.Added, result);
        Assert.Equal(key.PublicKey.Fingerprint, added!.Fingerprint);
        Assert.Equal("ssh-ed25519", added.KeyType);
        Assert.Equal(_clock.GetUtcNow(), added.CreatedAt);
        Assert.Null(added.LastUsedAt);

        var found = await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct));
        Assert.NotNull(found);
        Assert.Equal("alice-id", found.UserId);
        Assert.Equal("alice", found.UserName);
        Assert.Equal(key.PublicKey, found.PublicKey); // the exact blob, byte for byte

        var listed = await WithStoreAsync(s => s.ListAsync("alice-id", Ct));
        Assert.Equal([key.PublicKey.Fingerprint], listed.Select(k => k.Fingerprint));
        Assert.Equal("laptop", listed[0].Comment);
        Assert.Empty(await WithStoreAsync(s => s.ListAsync("bob-id", Ct)));

        Assert.False(await WithStoreAsync(s => s.RemoveAsync("bob-id", key.PublicKey.Fingerprint, Ct))); // not bob's
        Assert.True(await WithStoreAsync(s => s.RemoveAsync("alice-id", key.PublicKey.Fingerprint, Ct)));
        Assert.Null(await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct)));
        Assert.False(await WithStoreAsync(s => s.RemoveAsync("alice-id", key.PublicKey.Fingerprint, Ct)));
    }

    [Fact]
    public async Task An_unknown_fingerprint_is_not_found()
    {
        Assert.Null(await WithStoreAsync(s => s.FindAsync("SHA256:nothing", Ct)));
    }

    [Fact]
    public async Task A_fingerprint_belongs_to_one_account_only()
    {
        using var key = TestSigners.Ed25519();
        Assert.Equal(AddSshKeyResult.Added, (await WithStoreAsync(s => s.AddAsync("alice-id", key.PublicKey, "", Ct))).Result);

        Assert.Equal(AddSshKeyResult.FingerprintTaken, (await WithStoreAsync(s => s.AddAsync("bob-id", key.PublicKey, "", Ct))).Result);
        Assert.Equal(AddSshKeyResult.FingerprintTaken, (await WithStoreAsync(s => s.AddAsync("alice-id", key.PublicKey, "", Ct))).Result);
        Assert.Equal("alice-id", (await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct)))!.UserId);
    }

    [Fact]
    public async Task The_unique_index_holds_under_concurrent_inserts()
    {
        using var key = TestSigners.Ed25519();
        using var start = new ManualResetEventSlim();

        var attempts = Enumerable.Range(0, 16).Select(i => Task.Run(
            async () =>
            {
                start.Wait(Ct);
                return (await WithStoreAsync(s => s.AddAsync(i % 2 == 0 ? "alice-id" : "bob-id", key.PublicKey, $"try {i}", Ct))).Result;
            },
            Ct)).ToList();
        start.Set();
        var results = await Task.WhenAll(attempts);

        Assert.Single(results, r => r == AddSshKeyResult.Added);
        Assert.Equal(15, results.Count(r => r == AddSshKeyResult.FingerprintTaken));
        await using var db = NewContext();
        Assert.Equal(1, await db.SshKeys.CountAsync(Ct));
    }

    [Fact]
    public async Task Deleting_an_account_deletes_its_keys_in_the_database()
    {
        using var aliceKey = TestSigners.Ed25519();
        using var bobKey = TestSigners.Ed25519();
        await WithStoreAsync(s => s.AddAsync("alice-id", aliceKey.PublicKey, "", Ct));
        await WithStoreAsync(s => s.AddAsync("bob-id", bobKey.PublicKey, "", Ct));

        // A raw delete, so it's the foreign key's ON DELETE CASCADE that acts, not EF's change tracker.
        await using (var db = NewContext())
        {
            await db.Users.Where(u => u.Id == "alice-id").ExecuteDeleteAsync(Ct);
        }

        Assert.Null(await WithStoreAsync(s => s.FindAsync(aliceKey.PublicKey.Fingerprint, Ct)));
        Assert.NotNull(await WithStoreAsync(s => s.FindAsync(bobKey.PublicKey.Fingerprint, Ct)));
    }

    [Fact]
    public async Task Last_used_is_written_at_most_once_a_minute()
    {
        using var key = TestSigners.Ed25519();
        await WithStoreAsync(s => s.AddAsync("alice-id", key.PublicKey, "", Ct));
        var first = _clock.GetUtcNow();

        await TouchAsync();
        Assert.Equal(first, await LastUsedAsync());

        _clock.Advance(TimeSpan.FromSeconds(59));
        await TouchAsync();
        Assert.Equal(first, await LastUsedAsync()); // too soon

        _clock.Advance(TimeSpan.FromSeconds(2));
        await TouchAsync();
        Assert.Equal(first + TimeSpan.FromSeconds(61), await LastUsedAsync());

        async Task TouchAsync()
        {
            var found = await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct));
            await WithStoreAsync(async s => { await s.TouchAsync(found!, Ct); return 0; });
        }

        async Task<DateTimeOffset?> LastUsedAsync() => (await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct)))!.LastUsedAt;
    }

    [Fact]
    public async Task The_throttle_holds_even_with_a_stale_read()
    {
        using var key = TestSigners.Ed25519();
        await WithStoreAsync(s => s.AddAsync("alice-id", key.PublicKey, "", Ct));
        var stale = await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct)); // LastUsedAt null
        var first = _clock.GetUtcNow();

        await WithStoreAsync(async s => { await s.TouchAsync(stale!, Ct); return 0; });
        _clock.Advance(TimeSpan.FromSeconds(10));
        await WithStoreAsync(async s => { await s.TouchAsync(stale!, Ct); return 0; }); // still thinks it was never used

        Assert.Equal(first, (await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct)))!.LastUsedAt);
    }

    [Fact]
    public async Task A_row_whose_fingerprint_does_not_match_its_blob_is_not_trusted()
    {
        using var key = TestSigners.Ed25519();
        using var other = TestSigners.Ed25519();
        await WithStoreAsync(s => s.AddAsync("alice-id", key.PublicKey, "", Ct));
        await using (var db = NewContext())
        {
            await db.SshKeys.ExecuteUpdateAsync(set => set.SetProperty(k => k.PublicKeyBlob, other.PublicKey.Blob.ToArray()), Ct);
        }

        Assert.Null(await WithStoreAsync(s => s.FindAsync(key.PublicKey.Fingerprint, Ct)));
    }

    public void Dispose() => _config.Dispose();
}
