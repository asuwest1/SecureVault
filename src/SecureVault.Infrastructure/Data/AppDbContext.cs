using Microsoft.EntityFrameworkCore;
using SecureVault.Core.Entities;
using SecureVault.Infrastructure.Data.Configurations;

namespace SecureVault.Infrastructure.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<SystemState> SystemStates => Set<SystemState>();
    public DbSet<User> Users => Set<User>();
    public DbSet<Role> Roles => Set<Role>();
    public DbSet<UserRole> UserRoles => Set<UserRole>();
    public DbSet<Folder> Folders => Set<Folder>();
    public DbSet<Secret> Secrets => Set<Secret>();
    public DbSet<SecretVersion> SecretVersions => Set<SecretVersion>();
    public DbSet<SecretAcl> SecretAcls => Set<SecretAcl>();
    public DbSet<FolderAcl> FolderAcls => Set<FolderAcl>();
    public DbSet<ApiToken> ApiTokens => Set<ApiToken>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<AuditChainState> AuditChainStates => Set<AuditChainState>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<MfaRecoveryCode> MfaRecoveryCodes => Set<MfaRecoveryCode>();
    public DbSet<DirectoryGroupMapping> DirectoryGroupMappings => Set<DirectoryGroupMapping>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.Entity<SystemState>(b =>
        {
            b.ToTable("system_state");
            b.HasKey(s => s.Id);
            b.Property(s => s.Id).HasColumnName("id").ValueGeneratedNever();
            b.Property(s => s.IsInitialized).HasColumnName("is_initialized");
            b.Property(s => s.RequireMfa).HasColumnName("require_mfa").HasDefaultValue(false);
        });

        modelBuilder.ApplyConfiguration(new UserConfiguration());
        modelBuilder.ApplyConfiguration(new RoleConfiguration());
        modelBuilder.ApplyConfiguration(new UserRoleConfiguration());
        modelBuilder.ApplyConfiguration(new FolderConfiguration());
        modelBuilder.ApplyConfiguration(new SecretConfiguration());
        modelBuilder.ApplyConfiguration(new SecretVersionConfiguration());
        modelBuilder.ApplyConfiguration(new SecretAclConfiguration());
        modelBuilder.ApplyConfiguration(new FolderAclConfiguration());
        modelBuilder.ApplyConfiguration(new ApiTokenConfiguration());
        modelBuilder.ApplyConfiguration(new AuditLogConfiguration());
        modelBuilder.ApplyConfiguration(new AuditChainStateConfiguration());
        modelBuilder.ApplyConfiguration(new RefreshTokenConfiguration());
        modelBuilder.ApplyConfiguration(new MfaRecoveryCodeConfiguration());
        modelBuilder.ApplyConfiguration(new DirectoryGroupMappingConfiguration());
    }
}
