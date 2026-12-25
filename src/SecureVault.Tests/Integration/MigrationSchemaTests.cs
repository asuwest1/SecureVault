using FluentAssertions;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using SecureVault.Infrastructure.Data;
using Testcontainers.MsSql;
using Xunit;

namespace SecureVault.Tests.Integration;

/// <summary>
/// Compares the schema the migrations really create with the EF Core model. The snapshot
/// test cannot see this: hand-written migration SQL can disagree with the snapshot.
/// </summary>
[Trait("Category", "Integration")]
public class MigrationSchemaTests : IAsyncLifetime
{
    private readonly MsSqlContainer _sqlServer = new MsSqlBuilder()
        .WithImage("mcr.microsoft.com/mssql/server:2022-latest")
        .WithPassword("yourStrong(!)Password1")
        .Build();

    public Task InitializeAsync() => _sqlServer.StartAsync();
    public Task DisposeAsync() => _sqlServer.DisposeAsync().AsTask();

    [Fact]
    public async Task MigratedDatabase_MatchesModel()
    {
        // Own database: the container default is master, which has system tables of its own.
        var connectionString = new SqlConnectionStringBuilder(_sqlServer.GetConnectionString())
        {
            InitialCatalog = "securevault_schema"
        }.ConnectionString;
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlServer(connectionString)
            .UseSnakeCaseNamingConvention()
            .Options;
        await using var db = new AppDbContext(options);
        await db.Database.MigrateAsync();

        var tables = db.GetService<IDesignTimeModel>().Model.GetRelationalModel().Tables.ToList();

        var expectedColumns = tables.SelectMany(t => t.Columns.Select(c =>
            $"{t.Name}.{c.Name} {(c.IsNullable ? "null" : "not null")}"));
        var actualColumns = await QueryAsync(db, """
            SELECT CONCAT(t.name, '.', c.name, CASE c.is_nullable WHEN 1 THEN ' null' ELSE ' not null' END) AS Value
            FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id
            WHERE t.name <> '__EFMigrationsHistory'
            """);
        actualColumns.Should().BeEquivalentTo(expectedColumns);

        // SQL Server reports Restrict as NO_ACTION.
        var expectedForeignKeys = tables.SelectMany(t => t.ForeignKeyConstraints.Select(f =>
            $"{f.Name} {(f.OnDeleteAction == ReferentialAction.Cascade ? "CASCADE" : "NO_ACTION")}".ToLowerInvariant()));
        var actualForeignKeys = await QueryAsync(db, """
            SELECT LOWER(CONCAT(name, CASE delete_referential_action
                WHEN 0 THEN ' no_action' WHEN 1 THEN ' cascade' ELSE ' other' END)) AS Value
            FROM sys.foreign_keys
            """);
        actualForeignKeys.Should().BeEquivalentTo(expectedForeignKeys);

        var expectedIndexes = tables.SelectMany(t => t.Indexes.Select(i =>
            $"{i.Name} {(i.IsUnique ? "unique" : "non-unique")}".ToLowerInvariant()));
        var actualIndexes = await QueryAsync(db, """
            SELECT LOWER(CONCAT(i.name, CASE i.is_unique WHEN 1 THEN ' unique' ELSE ' non-unique' END)) AS Value
            FROM sys.indexes i JOIN sys.tables t ON t.object_id = i.object_id
            WHERE i.type > 0 AND i.is_primary_key = 0 AND t.name <> '__EFMigrationsHistory'
            """);
        actualIndexes.Should().BeEquivalentTo(expectedIndexes);
    }

    private static Task<List<string>> QueryAsync(AppDbContext db, string sql) =>
        db.Database.SqlQueryRaw<string>(sql).ToListAsync();
}
