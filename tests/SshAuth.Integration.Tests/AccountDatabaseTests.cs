using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SshAuth.Server.Accounts;

namespace SshAuth.Integration.Tests;

/// <summary>Roadmap 4.1: the SQLite database and its migrations.</summary>
[Trait("Roadmap", "4.1")]
public sealed class AccountDatabaseTests : IDisposable
{
    private readonly TempConfig _config = new();

    private static AppDbContext NewContext(string file) =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={file}").Options);

    [Fact]
    public void Migrations_apply_to_an_empty_database()
    {
        using var db = NewContext(_config.File("empty.db"));

        db.Database.Migrate();

        Assert.NotEmpty(db.Database.GetMigrations());
        Assert.Equal(db.Database.GetMigrations(), db.Database.GetAppliedMigrations());
        Assert.Empty(db.Database.GetPendingMigrations());
        // The tables exist and are usable.
        Assert.Equal(0, db.Users.Count());
        Assert.Equal(0, db.UsedRefreshTokens.Count());
    }

    [Fact]
    public void The_model_has_no_changes_missing_from_the_migrations()
    {
        using var db = NewContext(_config.File("model.db"));

        Assert.False(db.Database.HasPendingModelChanges(), "the model changed; run: dotnet ef migrations add <Name> --project src/SshAuth.Server --output-dir Accounts/Migrations");
    }

    [Fact]
    public void Migrating_twice_is_a_no_op()
    {
        var file = _config.File("twice.db");
        using (var db = NewContext(file))
        {
            db.Database.Migrate();
            db.Users.Add(new AppUser { UserName = "alice", NormalizedUserName = "ALICE" });
            db.SaveChanges();
        }

        using (var db = NewContext(file))
        {
            db.Database.Migrate();
            Assert.Equal("alice", Assert.Single(db.Users).UserName);
            Assert.True(db.Users.Single().PasswordLoginEnabled);
        }
    }

    [Fact]
    public async Task The_server_creates_and_migrates_its_database_on_first_start()
    {
        await using (var host = await TestHost.StartAsync(_config.Cert(), _config.HostKey()))
        {
            using var api = new AccountApi(host.BaseAddress);
            await api.SignUpAsync();
        }

        var file = _config.File("sshpoc.db");
        Assert.True(File.Exists(file));
        if (!OperatingSystem.IsWindows())
        {
            // It holds password hashes.
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
        }

        using var db = NewContext(file);
        Assert.Empty(db.Database.GetPendingMigrations());
        Assert.Equal("alice", Assert.Single(db.Users).UserName);
    }

    [Fact]
    public void A_relative_database_path_resolves_against_the_content_root()
    {
        var connection = AccountServices.SqliteFile("Data Source=data/x.db", _config.Path);

        Assert.Equal(_config.File(Path.Combine("data", "x.db")), new SqliteConnectionStringBuilder(connection).DataSource);
        Assert.True(File.Exists(_config.File(Path.Combine("data", "x.db"))));
        Assert.Equal("Data Source=:memory:", AccountServices.SqliteFile("Data Source=:memory:", _config.Path));
    }

    public void Dispose() => _config.Dispose();
}
