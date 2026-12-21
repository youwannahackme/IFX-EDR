using System.ComponentModel.DataAnnotations;

namespace SysGuard.Backend.Data.Entities;

public class SecurityEventRecord
{
    [Key]
    public string Id { get; set; } = Guid.NewGuid().ToString();

    public string EventType { get; set; } = string.Empty; // PROCESS_START, PROCESS_EXIT, ADMIN_ALERT, KEYLOGGER_FLAG, etc.

    public string Severity { get; set; } = "Info"; // Info, Warning, Critical

    public string SourceModule { get; set; } = string.Empty;

    public string DetailsJson { get; set; } = "{}";

    /// <summary>
    /// Optional correlation key linking this operational security event to a Forensic Vault IncidentRecord.Id.
    /// </summary>
    public string? IncidentId { get; set; }

    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
}

