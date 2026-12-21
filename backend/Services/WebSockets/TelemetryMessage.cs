namespace SysGuard.Backend.Services.WebSockets;

public class TelemetryMessage
{
    public string Type { get; set; } = string.Empty; // PROCESS_START, PROCESS_EXIT, ADMIN_ALERT, AUDIO_READY, NETWORK_UPDATE, SPYWARE_ALERT, FIREWALL_ACTION
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public object? Payload { get; set; }
}

