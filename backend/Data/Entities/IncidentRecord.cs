using System.ComponentModel.DataAnnotations;

namespace SysGuard.Backend.Data.Entities;

public class IncidentRecord
{
    [Key]
    public string Id { get; set; } = Guid.NewGuid().ToString();

    [Required]
    public string ProcessName { get; set; } = string.Empty;

    public int Pid { get; set; }

    public int ParentPid { get; set; }

    public string? ParentProcessName { get; set; }

    public string ExecutablePath { get; set; } = string.Empty;

    public string? CommandLine { get; set; }

    public string Sha256Hash { get; set; } = string.Empty;

    public string ElevationType { get; set; } = "FullAdmin";

    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    public string VaultDirectory { get; set; } = string.Empty;

    public string ScreenSnapshotPath { get; set; } = string.Empty;

    public string WebcamImagePath { get; set; } = string.Empty;

    public string AudioFilePath { get; set; } = string.Empty;

    public string AudioStatus { get; set; } = "Recording"; // Recording, Ready, Failed, Disabled

    public int AudioDurationSeconds { get; set; } = 30;

    public string DiscordDeliveryStatus { get; set; } = "Pending"; // Delivered, Failed, Skipped

    public string? DiscordErrorMessage { get; set; }

    public string? EvidenceManifestJson { get; set; }

    public string? IncidentSignature { get; set; }

    public string? PreviousIncidentHash { get; set; }

    public long SequenceNumber { get; set; } = 0;

    // Phase 2: Auditable Tombstone, Artifact Binding, Capture Purpose & Encrypted Metadata
    public string RecordType { get; set; } = "INCIDENT"; // "INCIDENT" | "TOMBSTONE" | "ARTIFACT_BINDING"

    public string? TombstoneTargetId { get; set; }

    public string? DeletionReason { get; set; }

    public bool IsPurged { get; set; } = false;

    public string? EncryptedMetadataPayload { get; set; }

    public string? CapturePurpose { get; set; }
}
