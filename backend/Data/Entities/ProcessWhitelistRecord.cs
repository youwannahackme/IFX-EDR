using System.ComponentModel.DataAnnotations;

namespace SysGuard.Backend.Data.Entities;

public class ProcessWhitelistRecord
{
    [Key]
    public string Sha256Hash { get; set; } = string.Empty;

    public string ProcessName { get; set; } = string.Empty;

    public DateTime AddedAt { get; set; } = DateTime.UtcNow;

    public string? Reason { get; set; }
}

