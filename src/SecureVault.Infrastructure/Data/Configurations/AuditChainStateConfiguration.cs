using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SecureVault.Core.Entities;

namespace SecureVault.Infrastructure.Data.Configurations;

public class AuditChainStateConfiguration : IEntityTypeConfiguration<AuditChainState>
{
    public void Configure(EntityTypeBuilder<AuditChainState> builder)
    {
        builder.ToTable("audit_chain");
        builder.HasKey(s => s.Id);
        builder.Property(s => s.Id).HasColumnName("id").ValueGeneratedNever();
        builder.Property(s => s.KeyEnc).HasColumnName("key_enc").IsRequired();
        builder.Property(s => s.AnchorId).HasColumnName("anchor_id");
        builder.Property(s => s.AnchorHash).HasColumnName("anchor_hash").HasMaxLength(32).IsRequired();
        builder.Property(s => s.AnchorMac).HasColumnName("anchor_mac").HasMaxLength(32).IsRequired();
        builder.Property(s => s.HeadId).HasColumnName("head_id");
        builder.Property(s => s.HeadHash).HasColumnName("head_hash").HasMaxLength(32).IsRequired();
        builder.Property(s => s.HeadMac).HasColumnName("head_mac").HasMaxLength(32).IsRequired();
    }
}
