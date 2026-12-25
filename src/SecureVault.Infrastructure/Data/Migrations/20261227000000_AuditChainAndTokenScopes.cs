using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SecureVault.Infrastructure.Data.Migrations
{
    /// <summary>
    /// Tamper-evident audit log with working retention, scoped API tokens that always expire,
    /// and removal of the column that held plaintext notes.
    /// </summary>
    public partial class AuditChainAndTokenScopes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                "IF EXISTS (SELECT 1 FROM secrets WHERE notes IS NOT NULL AND notes <> '') " +
                "THROW 51000, 'Some notes are not encrypted yet. Start the previous version once to encrypt them, then try again.', 1;");
            migrationBuilder.DropColumn(name: "notes", table: "secrets");

            migrationBuilder.AddColumn<byte[]>(
                name: "hash",
                table: "audit_log",
                type: "varbinary(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "audit_chain",
                columns: table => new
                {
                    id = table.Column<int>(type: "int", nullable: false),
                    key_enc = table.Column<byte[]>(type: "varbinary(max)", nullable: false),
                    anchor_id = table.Column<long>(type: "bigint", nullable: false),
                    anchor_hash = table.Column<byte[]>(type: "varbinary(32)", maxLength: 32, nullable: false),
                    anchor_mac = table.Column<byte[]>(type: "varbinary(32)", maxLength: 32, nullable: false),
                    head_id = table.Column<long>(type: "bigint", nullable: false),
                    head_hash = table.Column<byte[]>(type: "varbinary(32)", maxLength: 32, nullable: false),
                    head_mac = table.Column<byte[]>(type: "varbinary(32)", maxLength: 32, nullable: false)
                },
                constraints: table => table.PrimaryKey("pk_audit_chain", x => x.id));

            // Runs as the database owner, because the application may not delete audit entries
            // itself. The one-year limit holds even if the application is compromised.
            migrationBuilder.Sql(@"
                CREATE PROCEDURE dbo.trim_audit_log @through_id bigint
                WITH EXECUTE AS OWNER AS
                BEGIN
                    SET NOCOUNT ON;
                    DECLARE @before bigint = (SELECT COUNT_BIG(*) FROM dbo.audit_log WHERE id <= @through_id);
                    DELETE FROM dbo.audit_log
                    WHERE id <= @through_id AND event_time < DATEADD(DAY, -365, SYSDATETIMEOFFSET());
                    SELECT @before - (SELECT COUNT_BIG(*) FROM dbo.audit_log WHERE id <= @through_id);
                END;
            ");

            // Existing tokens could do everything and might never expire: make them read-only
            migrationBuilder.AddColumn<int>(
                name: "scope",
                table: "api_tokens",
                type: "int",
                nullable: false,
                defaultValue: 0);
            migrationBuilder.Sql(
                "UPDATE api_tokens SET expires_at = DATEADD(DAY, 90, SYSDATETIMEOFFSET()) WHERE expires_at IS NULL;");
            migrationBuilder.AlterColumn<DateTimeOffset>(
                name: "expires_at",
                table: "api_tokens",
                type: "datetimeoffset",
                nullable: false,
                oldClrType: typeof(DateTimeOffset),
                oldType: "datetimeoffset",
                oldNullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<DateTimeOffset>(
                name: "expires_at",
                table: "api_tokens",
                type: "datetimeoffset",
                nullable: true,
                oldClrType: typeof(DateTimeOffset),
                oldType: "datetimeoffset");
            migrationBuilder.DropColumn(name: "scope", table: "api_tokens");
            migrationBuilder.Sql("DROP PROCEDURE dbo.trim_audit_log;");
            migrationBuilder.DropTable(name: "audit_chain");
            migrationBuilder.DropColumn(name: "hash", table: "audit_log");
            migrationBuilder.AddColumn<string>(
                name: "notes",
                table: "secrets",
                type: "nvarchar(max)",
                maxLength: 4096,
                nullable: true);
        }
    }
}
