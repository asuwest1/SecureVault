using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SecureVault.Infrastructure.Data.Migrations
{
    /// <summary>Directory (AD) accounts, group-to-role mapping and mandatory MFA.</summary>
    public partial class DirectorySignIn : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "directory_id",
                table: "users",
                type: "uniqueidentifier",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "require_mfa",
                table: "users",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "from_directory",
                table: "user_roles",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "require_mfa",
                table: "system_state",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.CreateTable(
                name: "directory_group_mappings",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uniqueidentifier", nullable: false, defaultValueSql: "NEWID()"),
                    group_name = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    role_id = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_directory_group_mappings", x => x.id);
                    table.ForeignKey(
                        name: "fk_directory_group_mappings_roles_role_id",
                        column: x => x.role_id,
                        principalTable: "roles",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ix_users_directory_id",
                table: "users",
                column: "directory_id",
                unique: true,
                filter: "[directory_id] IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "ix_directory_group_mappings_group_name_role_id",
                table: "directory_group_mappings",
                columns: new[] { "group_name", "role_id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_directory_group_mappings_role_id",
                table: "directory_group_mappings",
                column: "role_id");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(name: "directory_group_mappings");
            migrationBuilder.DropIndex(name: "ix_users_directory_id", table: "users");
            migrationBuilder.DropColumn(name: "directory_id", table: "users");
            migrationBuilder.DropColumn(name: "require_mfa", table: "users");
            migrationBuilder.DropColumn(name: "from_directory", table: "user_roles");
            migrationBuilder.DropColumn(name: "require_mfa", table: "system_state");
        }
    }
}
