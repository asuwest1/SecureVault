using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SecureVault.Core.Entities;

namespace SecureVault.Infrastructure.Data.Configurations;

public class DirectoryGroupMappingConfiguration : IEntityTypeConfiguration<DirectoryGroupMapping>
{
    public void Configure(EntityTypeBuilder<DirectoryGroupMapping> builder)
    {
        builder.ToTable("directory_group_mappings");
        builder.HasKey(m => m.Id);

        builder.Property(m => m.Id).HasColumnName("id").HasDefaultValueSql("NEWID()");
        builder.Property(m => m.GroupName).HasColumnName("group_name").HasMaxLength(256).IsRequired();
        builder.Property(m => m.RoleId).HasColumnName("role_id").IsRequired();

        builder.HasOne(m => m.Role)
            .WithMany()
            .HasForeignKey(m => m.RoleId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(m => new { m.GroupName, m.RoleId }).IsUnique();
        builder.HasIndex(m => m.RoleId);
    }
}
