using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SecureVault.Infrastructure.Data.Migrations
{
    /// <summary>
    /// First migration with a model snapshot, so later ones can be generated with
    /// "dotnet ef migrations add". Adds the one index the model expected but the
    /// hand-written migrations never created.
    /// </summary>
    public partial class ModelBaseline : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateIndex(
                name: "ix_secrets_created_by_user_id",
                table: "secrets",
                column: "created_by_user_id");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ix_secrets_created_by_user_id",
                table: "secrets");
        }
    }
}
