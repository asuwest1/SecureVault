using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SecureVault.Infrastructure.Data.Migrations
{
    /// <summary>
    /// Columns for encrypted notes. SQL Server never sees the master key, so existing notes are
    /// encrypted by NotesEncryptionJob when the application starts, not here.
    /// </summary>
    public partial class EncryptedNotes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<byte[]>(
                name: "notes_enc",
                table: "secrets",
                type: "varbinary(max)",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "notes_dek_enc",
                table: "secrets",
                type: "varbinary(max)",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Dropping the columns would destroy notes that exist only in encrypted form
            migrationBuilder.Sql(
                "IF EXISTS (SELECT 1 FROM secrets WHERE notes_enc IS NOT NULL) " +
                "THROW 51000, 'Encrypted notes would be lost. Restore a backup instead.', 1;");
            migrationBuilder.DropColumn(name: "notes_enc", table: "secrets");
            migrationBuilder.DropColumn(name: "notes_dek_enc", table: "secrets");
        }
    }
}
