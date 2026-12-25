using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using SecureVault.Infrastructure.Data;
using Xunit;

namespace SecureVault.Tests.Unit;

public class MigrationModelTests
{
    /// <summary>
    /// Fails when an entity or its configuration changes without a matching migration.
    /// Never opens a database connection.
    /// </summary>
    [Fact]
    public void Model_MatchesMigrationSnapshot()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlServer("Server=unused")
            .UseSnakeCaseNamingConvention()
            .Options;
        using var db = new AppDbContext(options);

        var snapshot = db.GetService<IMigrationsAssembly>().ModelSnapshot;
        snapshot.Should().NotBeNull("migrations need a model snapshot");

        var snapshotModel = snapshot!.Model;
        if (snapshotModel is IMutableModel mutable) snapshotModel = mutable.FinalizeModel();
        snapshotModel = db.GetService<IModelRuntimeInitializer>().Initialize(snapshotModel);

        var differences = db.GetService<IMigrationsModelDiffer>().GetDifferences(
            snapshotModel.GetRelationalModel(),
            db.GetService<IDesignTimeModel>().Model.GetRelationalModel());

        differences.Select(Describe).Should().BeEmpty(
            "every model change needs a migration (dotnet ef migrations add)");
    }

    private static string Describe(Microsoft.EntityFrameworkCore.Migrations.Operations.MigrationOperation op) =>
        op.GetType().Name + " " + string.Join(", ", op.GetType().GetProperties()
            .Where(p => p.Name is "Name" or "Table" or "NewName" or "OnDelete" or "ColumnType" or "DefaultValueSql")
            .Select(p => $"{p.Name}={p.GetValue(op)}"));
}
