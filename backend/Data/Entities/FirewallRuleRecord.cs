using System.ComponentModel.DataAnnotations;

namespace SysGuard.Backend.Data.Entities;

public class FirewallRuleRecord
{
    [Key]
    public string Id { get; set; } = Guid.NewGuid().ToString();

    [Required]
    public string TargetType { get; set; } = "IP"; // IP or Executable

    [Required]
    public string TargetValue { get; set; } = string.Empty; // e.g. 192.168.1.100 or C:\path\app.exe

    public string Direction { get; set; } = "Outbound"; // Outbound or Inbound

    public string Action { get; set; } = "Block"; // Block or Allow

    public string RuleName { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public bool IsActive { get; set; } = true;
}

