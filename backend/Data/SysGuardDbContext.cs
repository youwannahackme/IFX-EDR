using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data.Entities;

namespace SysGuard.Backend.Data;

public class SysGuardDbContext : DbContext
{
    public SysGuardDbContext(DbContextOptions<SysGuardDbContext> options) : base(options)
    {
    }

    public DbSet<IncidentRecord> Incidents => Set<IncidentRecord>();
    public DbSet<FirewallRuleRecord> FirewallRules => Set<FirewallRuleRecord>();
    public DbSet<ProcessWhitelistRecord> WhitelistedHashes => Set<ProcessWhitelistRecord>();
    public DbSet<SecurityEventRecord> SecurityEvents => Set<SecurityEventRecord>();
    public DbSet<SettingRecord> Settings => Set<SettingRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<IncidentRecord>()
            .HasIndex(i => i.Timestamp);

        modelBuilder.Entity<IncidentRecord>()
            .HasIndex(i => i.SequenceNumber);

        modelBuilder.Entity<IncidentRecord>()
            .HasIndex(i => i.Sha256Hash);

        modelBuilder.Entity<FirewallRuleRecord>()
            .HasIndex(f => f.TargetValue);

        modelBuilder.Entity<SecurityEventRecord>()
            .HasIndex(s => s.Timestamp);

        modelBuilder.Entity<SecurityEventRecord>()
            .HasIndex(s => s.EventType);
    }
}

