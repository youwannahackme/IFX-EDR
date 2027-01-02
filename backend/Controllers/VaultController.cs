using System.Security.AccessControl;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Native.Linux;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Forensics;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class VaultController : ControllerBase
{
    private readonly SysGuardDbContext _db;

    // Serializes all forensic chain mutations so concurrent elevated launches, tombstones,
    // artifact bindings, and retention sweeps never race on SequenceNumber or PreviousIncidentHash.
    private static readonly SemaphoreSlim ChainWriteLock = new(1, 1);

    public VaultController(SysGuardDbContext db)
    {
        _db = db;
    }

    public record EncryptedIncidentMetadata(string? CommandLine, string ExecutablePath, string? ParentProcessName);

    public static void EncryptSensitiveMetadata(IncidentRecord incident, byte[]? overrideMediaKey = null)
    {
        try
        {
            var meta = new EncryptedIncidentMetadata(
                incident.CommandLine,
                incident.ExecutablePath,
                incident.ParentProcessName);
            string json = JsonSerializer.Serialize(meta);
            incident.EncryptedMetadataPayload = EvidenceEncryptionService.EncryptString(
                json,
                incident.Id,
                "metadata",
                overrideMediaKey);

            // Redact plaintext command line at rest in SQLite once encrypted payload is stored
            if (!string.IsNullOrEmpty(incident.CommandLine))
            {
                incident.CommandLine = "[ENCRYPTED_IN_VAULT]";
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Vault] Metadata encryption notice: {ex.Message}");
        }
    }

    public static IncidentRecord ProjectDecryptedIncident(IncidentRecord source, byte[]? overrideMediaKey = null)
    {
        var copy = new IncidentRecord
        {
            Id = source.Id,
            ProcessName = source.ProcessName,
            Pid = source.Pid,
            ParentPid = source.ParentPid,
            ParentProcessName = source.ParentProcessName,
            ExecutablePath = source.ExecutablePath,
            CommandLine = source.CommandLine,
            Sha256Hash = source.Sha256Hash,
            ElevationType = source.ElevationType,
            Timestamp = source.Timestamp,
            VaultDirectory = source.VaultDirectory,
            ScreenSnapshotPath = source.ScreenSnapshotPath,
            WebcamImagePath = source.WebcamImagePath,
            AudioFilePath = source.AudioFilePath,
            AudioStatus = source.AudioStatus,
            AudioDurationSeconds = source.AudioDurationSeconds,
            DiscordDeliveryStatus = source.DiscordDeliveryStatus,
            DiscordErrorMessage = source.DiscordErrorMessage,
            EvidenceManifestJson = source.EvidenceManifestJson,
            IncidentSignature = source.IncidentSignature,
            PreviousIncidentHash = source.PreviousIncidentHash,
            SequenceNumber = source.SequenceNumber,
            RecordType = source.RecordType,
            TombstoneTargetId = source.TombstoneTargetId,
            DeletionReason = source.DeletionReason,
            IsPurged = source.IsPurged,
            CapturePurpose = source.CapturePurpose
        };

        if (!string.IsNullOrWhiteSpace(source.EncryptedMetadataPayload))
        {
            try
            {
                string json = EvidenceEncryptionService.DecryptString(
                    source.EncryptedMetadataPayload,
                    source.Id,
                    "metadata",
                    overrideMediaKey);
                var meta = JsonSerializer.Deserialize<EncryptedIncidentMetadata>(json);
                if (meta != null)
                {
                    copy.CommandLine = meta.CommandLine;
                    copy.ExecutablePath = meta.ExecutablePath;
                    copy.ParentProcessName = meta.ParentProcessName;
                }
            }
            catch
            {
                copy.CommandLine = "[METADATA_DECRYPTION_FAILED]";
            }
        }

        return copy;
    }

    [HttpGet]
    public async Task<IActionResult> GetIncidents([FromQuery] bool includeTombstones = false)
    {
        IQueryable<IncidentRecord> query = _db.Incidents.AsNoTracking();
        if (!includeTombstones)
        {
            query = query.Where(i => i.RecordType == "INCIDENT" && !i.IsPurged);
        }

        var incidents = await query
            .OrderByDescending(i => i.Timestamp)
            .Take(100)
            .ToListAsync();

        var projected = incidents.Select(i => ProjectDecryptedIncident(i)).ToList();
        return Ok(projected);
    }

    [HttpGet("{id}")]
    public async Task<IActionResult> GetIncidentById(string id)
    {
        var incident = await _db.Incidents.AsNoTracking().FirstOrDefaultAsync(i => i.Id == id);
        if (incident == null) return NotFound();
        return Ok(ProjectDecryptedIncident(incident));
    }

    [HttpGet("{id}/image/{type}")]
    public async Task<IActionResult> GetIncidentImage(string id, string type)
    {
        var incident = await _db.Incidents.AsNoTracking().FirstOrDefaultAsync(i => i.Id == id);
        if (incident == null || incident.IsPurged) return NotFound();

        string normalizedType = type.ToLowerInvariant() switch
        {
            "snapshot" or "screen" => "snapshot",
            "webcam" or "camera" => "webcam",
            _ => string.Empty
        };

        string filePath = normalizedType switch
        {
            "snapshot" => incident.ScreenSnapshotPath,
            "webcam" => incident.WebcamImagePath,
            _ => string.Empty
        };

        if (string.IsNullOrEmpty(filePath) || !System.IO.File.Exists(filePath))
        {
            return NotFound(new { message = $"Image '{type}' not found for incident {id}" });
        }

        if (!IsPathWithinVault(filePath))
        {
            return Forbid();
        }

        string contentType = normalizedType == "snapshot" ? "image/png" : "image/jpeg";
        try
        {
            byte[] plaintext = EvidenceEncryptionService.ReadArtifactPlaintextBytes(filePath, incident.Id, normalizedType, out _);
            Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
            return File(plaintext, contentType);
        }
        catch (CryptographicException)
        {
            return StatusCode(StatusCodes.Status500InternalServerError, new { error = "EVIDENCE_INTEGRITY_FAILED", message = "Encrypted image failed authenticity verification (tampered or wrong key)." });
        }
    }

    [HttpGet("{id}/audio")]
    public async Task<IActionResult> StreamIncidentAudio(string id)
    {
        var incident = await _db.Incidents.AsNoTracking().FirstOrDefaultAsync(i => i.Id == id);
        if (incident == null || incident.IsPurged) return NotFound();

        if (string.IsNullOrEmpty(incident.AudioFilePath) || !System.IO.File.Exists(incident.AudioFilePath))
        {
            return NotFound(new { message = "Ambient audio recording file not found on disk." });
        }

        if (!IsPathWithinVault(incident.AudioFilePath))
        {
            return Forbid();
        }

        try
        {
            byte[] plaintext = EvidenceEncryptionService.ReadArtifactPlaintextBytes(incident.AudioFilePath, incident.Id, "audio", out _);
            Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
            // ASP.NET Core File(byte[], ..., enableRangeProcessing: true) natively supports HTTP 206 Partial Content
            return File(plaintext, "audio/wav", enableRangeProcessing: true);
        }
        catch (CryptographicException)
        {
            return StatusCode(StatusCodes.Status500InternalServerError, new { error = "EVIDENCE_INTEGRITY_FAILED", message = "Encrypted audio failed authenticity verification (tampered or wrong key)." });
        }
    }

    [HttpGet("{id}/verify")]
    public async Task<IActionResult> VerifyIncident(string id)
    {
        var incident = await _db.Incidents.AsNoTracking().FirstOrDefaultAsync(i => i.Id == id);
        if (incident == null) return NotFound(new { message = "Incident not found" });

        var (mediaValid, mediaDetails, snapHash, camHash, audioHash) = await VerifyIncidentMediaArtifactsAsync(_db, incident);

        return Ok(new
        {
            incidentId = incident.Id,
            timestamp = incident.Timestamp,
            processName = incident.ProcessName,
            pid = incident.Pid,
            isPurged = incident.IsPurged,
            recordType = incident.RecordType,
            evidenceIntegrity = new
            {
                snapshot = new { exists = !string.IsNullOrEmpty(incident.ScreenSnapshotPath) && System.IO.File.Exists(incident.ScreenSnapshotPath), sha256 = snapHash, path = incident.ScreenSnapshotPath },
                webcam = new { exists = !string.IsNullOrEmpty(incident.WebcamImagePath) && System.IO.File.Exists(incident.WebcamImagePath), sha256 = camHash, path = incident.WebcamImagePath },
                audio = new { exists = !string.IsNullOrEmpty(incident.AudioFilePath) && System.IO.File.Exists(incident.AudioFilePath), sha256 = audioHash, status = incident.AudioStatus }
            },
            manifestMatch = mediaValid,
            mediaError = mediaDetails,
            chainSignature = incident.IncidentSignature ?? ComputeIncidentSignature(incident, incident.PreviousIncidentHash ?? "GENESIS"),
            verified = mediaValid
        });
    }

    [HttpGet("{id}/export")]
    public async Task<IActionResult> ExportIncident(string id)
    {
        var incident = await _db.Incidents.AsNoTracking().FirstOrDefaultAsync(i => i.Id == id);
        if (incident == null) return NotFound(new { message = "Incident not found" });

        var decrypted = ProjectDecryptedIncident(incident);
        var (_, _, snapHash, camHash, audioHash) = await VerifyIncidentMediaArtifactsAsync(_db, incident);

        var exportPackage = new
        {
            ManifestVersion = "2.0-EDR-FORENSIC-PACKAGE",
            ExportTimestamp = DateTime.UtcNow,
            Incident = decrypted,
            ForensicHashes = new
            {
                SnapshotSha256 = snapHash ?? "MISSING",
                WebcamSha256 = camHash ?? "MISSING",
                AudioSha256 = audioHash ?? "N/A"
            },
            ChainSignature = incident.IncidentSignature ?? ComputeIncidentSignature(incident, incident.PreviousIncidentHash ?? "GENESIS"),
            NodeIdentity = new
            {
                MachineName = Environment.MachineName,
                OsVersion = Environment.OSVersion.ToString(),
                UserDomain = Environment.UserDomainName
            }
        };

        return Ok(exportPackage);
    }

    public enum KeyLifecycleState
    {
        Loaded,
        GenesisCreated,
        CorruptOrUnavailable
    }

    public static KeyLifecycleState CurrentKeyLifecycle { get; private set; } = KeyLifecycleState.Loaded;
    public static string KeyErrorMessage { get; private set; } = string.Empty;

    private static readonly byte[] HmacKey = GetOrInitializeHmacKey();

    public static byte[] LoadOrCreateDpapiKey(string keyPath, out KeyLifecycleState state, out string errorMessage)
    {
        if (!OperatingSystem.IsWindows())
        {
            return LinuxSecurityApi.LoadOrCreateProtectedKey(keyPath, out state, out errorMessage);
        }

        return LoadOrCreateDpapiKeyWindows(keyPath, out state, out errorMessage);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static byte[] LoadOrCreateDpapiKeyWindows(string keyPath, out KeyLifecycleState state, out string errorMessage)
    {
        errorMessage = string.Empty;
        try
        {
            string? keyDir = Path.GetDirectoryName(keyPath);
            if (!string.IsNullOrEmpty(keyDir))
            {
                Directory.CreateDirectory(keyDir);
            }

            if (System.IO.File.Exists(keyPath))
            {
                try
                {
                    byte[] enc = System.IO.File.ReadAllBytes(keyPath);
                    byte[] decrypted = ProtectedData.Unprotect(enc, null, DataProtectionScope.CurrentUser);
                    if (decrypted.Length < 16)
                    {
                        state = KeyLifecycleState.CorruptOrUnavailable;
                        errorMessage = "DPAPI keyfile decrypted to an unexpectedly short key (< 16 bytes).";
                        return Array.Empty<byte>();
                    }
                    state = KeyLifecycleState.Loaded;
                    return decrypted;
                }
                catch (Exception ex)
                {
                    // SAFETY SHIELD: An existing key exists but cannot be decrypted in current context.
                    // DO NOT silently regenerate or overwrite the keyfile, as that would invalidate all previous evidence!
                    state = KeyLifecycleState.CorruptOrUnavailable;
                    errorMessage = $"DPAPI decryption failed: {ex.Message}. Running under unprivileged/foreign user profile or keyfile is corrupted.";
                    return Array.Empty<byte>();
                }
            }

            // Genesis installation: create new 256-bit master key protected with CurrentUser DPAPI
            byte[] rawKey = new byte[32];
            RandomNumberGenerator.Fill(rawKey);
            try
            {
                byte[] enc = ProtectedData.Protect(rawKey, null, DataProtectionScope.CurrentUser);
                System.IO.File.WriteAllBytes(keyPath, enc);
                state = KeyLifecycleState.GenesisCreated;
                return rawKey;
            }
            catch (Exception ex)
            {
                state = KeyLifecycleState.CorruptOrUnavailable;
                errorMessage = $"DPAPI key creation failed: {ex.Message}";
                return Array.Empty<byte>();
            }
        }
        catch (Exception ex)
        {
            // Fail closed: NEVER silently fall back to a hardcoded static key
            state = KeyLifecycleState.CorruptOrUnavailable;
            errorMessage = $"DPAPI key storage unavailable: {ex.Message}";
            return Array.Empty<byte>();
        }
    }

    private static byte[] GetOrInitializeHmacKey()
    {
        string keyPath = Path.Combine(PlatformPaths.GetSecurityDirectory(), "vault_hmac.key");
        byte[] key = LoadOrCreateDpapiKey(keyPath, out var state, out var err);
        CurrentKeyLifecycle = state;
        KeyErrorMessage = err;
        return key;
    }

    public record ChainAnchor(
        long LastSequence,
        string LastIncidentId,
        string LastSignature,
        DateTime TimestampUtc,
        string AnchorHmac);

    private static string GetAnchorPath()
    {
        return Path.Combine(PlatformPaths.GetSecurityDirectory(), "chain_anchor.manifest");
    }

    private static string FormatCanonicalUtc(DateTime timestamp)
    {
        DateTime utc = timestamp.Kind == DateTimeKind.Local
            ? timestamp.ToUniversalTime()
            : DateTime.SpecifyKind(timestamp, DateTimeKind.Utc);
        return utc.ToString("O");
    }

    public static void UpdateChainAnchor(IncidentRecord record, string? overrideAnchorPath = null, byte[]? overrideKey = null)
    {
        byte[] key = overrideKey ?? HmacKey;
        if (key == null || key.Length == 0) return;
        try
        {
            string path = overrideAnchorPath ?? GetAnchorPath();
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

            string canonicalTs = FormatCanonicalUtc(record.Timestamp);
            string raw = $"{record.SequenceNumber}|{record.Id}|{record.IncidentSignature}|{canonicalTs}";
            using var hmac = new HMACSHA256(key);
            string anchorHmac = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(raw)));

            var anchor = new ChainAnchor(record.SequenceNumber, record.Id, record.IncidentSignature ?? "", DateTime.SpecifyKind(record.Timestamp.Kind == DateTimeKind.Local ? record.Timestamp.ToUniversalTime() : record.Timestamp, DateTimeKind.Utc), anchorHmac);
            string json = JsonSerializer.Serialize(anchor);

            // Atomic write prevents partial/corrupt anchor manifests on crash
            string tempPath = path + $".{Guid.NewGuid():N}.tmp";
            System.IO.File.WriteAllText(tempPath, json);
            System.IO.File.Move(tempPath, path, overwrite: true);

            ApplyStrictFileDacl(path);
        }
        catch { }
    }

    private static void ApplyStrictFileDacl(string filePath)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            LinuxSecurityApi.SecureSensitiveFile(filePath);
            return;
        }

        if (!OperatingSystem.IsWindows()) return;
        ApplyStrictFileDaclWindows(filePath);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ApplyStrictFileDaclWindows(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            var fileSec = new FileSecurity();
            fileSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var currentUser = WindowsIdentity.GetCurrent().User;

            fileSec.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileSec.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
            if (currentUser != null && !currentUser.Equals(systemSid) && !currentUser.Equals(adminSid))
            {
                fileSec.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
            }
            fileInfo.SetAccessControl(fileSec);
        }
        catch { }
    }

    public static ChainAnchor? ReadChainAnchor(string? overrideAnchorPath = null, byte[]? overrideKey = null)
    {
        try
        {
            byte[] key = overrideKey ?? HmacKey;
            string path = overrideAnchorPath ?? GetAnchorPath();
            if (!System.IO.File.Exists(path)) return null;
            string json = System.IO.File.ReadAllText(path);
            var anchor = JsonSerializer.Deserialize<ChainAnchor>(json);
            if (anchor == null || key == null || key.Length == 0) return null;

            string raw = $"{anchor.LastSequence}|{anchor.LastIncidentId}|{anchor.LastSignature}|{FormatCanonicalUtc(anchor.TimestampUtc)}";
            using var hmac = new HMACSHA256(key);
            string expectedHmac = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(raw)));
            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(expectedHmac),
                Encoding.UTF8.GetBytes(anchor.AnchorHmac ?? string.Empty)))
            {
                return null;
            }
            return anchor;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Serialized, transactional incident append with rollback pre-check and atomic anchor update.
    /// Prevents concurrent sequence collisions and refuses to silently overwrite an anchor ahead of a rolled-back DB.
    /// </summary>
    public static async Task SignAndAnchorIncidentAsync(
        SysGuardDbContext db,
        IncidentRecord incident,
        string? overrideAnchorPath = null,
        byte[]? overrideKey = null,
        bool encryptMetadata = false,
        byte[]? overrideMediaKey = null)
    {
        await ChainWriteLock.WaitAsync();
        try
        {
            await using var tx = await db.Database.BeginTransactionAsync();

            var lastIncident = await db.Incidents
                .OrderByDescending(i => i.SequenceNumber)
                .FirstOrDefaultAsync();

            string anchorPath = overrideAnchorPath ?? GetAnchorPath();
            if (System.IO.File.Exists(anchorPath))
            {
                var existingAnchor = ReadChainAnchor(anchorPath, overrideKey);
                if (existingAnchor == null)
                {
                    throw new InvalidOperationException("ANCHOR_FILE_TAMPERED: Refusing to append to a chain whose external anchor failed HMAC validation.");
                }

                long dbHeadSeq = lastIncident?.SequenceNumber ?? 0;
                if (existingAnchor.LastSequence > dbHeadSeq)
                {
                    throw new InvalidOperationException(
                        $"DATABASE_ROLLBACK_DETECTED: External signed anchor is at sequence #{existingAnchor.LastSequence}, but database head is #{dbHeadSeq}. Refusing to overwrite anchor.");
                }
            }

            if (encryptMetadata)
            {
                EncryptSensitiveMetadata(incident, overrideMediaKey);
            }

            incident.SequenceNumber = (lastIncident?.SequenceNumber ?? 0) + 1;
            incident.PreviousIncidentHash = lastIncident?.IncidentSignature ?? "GENESIS";
            incident.IncidentSignature = ComputeIncidentSignature(incident, incident.PreviousIncidentHash, overrideKey);

            db.Incidents.Add(incident);
            await db.SaveChangesAsync();
            await tx.CommitAsync();

            UpdateChainAnchor(incident, overrideAnchorPath, overrideKey);
        }
        finally
        {
            ChainWriteLock.Release();
        }
    }

    /// <summary>
    /// Appends a signed ARTIFACT_BINDING chain record for asynchronous artifacts (such as ambient audio)
    /// without mutating or rewriting the original signed incident record.
    /// </summary>
    public static async Task<IncidentRecord?> AppendArtifactBindingAsync(
        SysGuardDbContext db,
        string targetIncidentId,
        string artifactType,
        string artifactSha256,
        string? overrideAnchorPath = null,
        byte[]? overrideKey = null)
    {
        var manifest = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            [$"{artifactType}Hash"] = artifactSha256,
            ["boundAt"] = DateTime.UtcNow.ToString("O")
        });

        var bindingRecord = new IncidentRecord
        {
            Id = $"BIND_{Guid.NewGuid():N}",
            ProcessName = $"ARTIFACT_BINDING:{artifactType}",
            Pid = 0,
            ParentPid = 0,
            Sha256Hash = artifactSha256,
            ElevationType = "Audit",
            Timestamp = DateTime.UtcNow,
            AudioStatus = "N/A",
            DiscordDeliveryStatus = "N/A",
            RecordType = "ARTIFACT_BINDING",
            TombstoneTargetId = targetIncidentId,
            EvidenceManifestJson = manifest
        };

        await SignAndAnchorIncidentAsync(db, bindingRecord, overrideAnchorPath, overrideKey);
        return bindingRecord;
    }

    /// <summary>
    /// Auditable deletion via signed TOMBSTONE record.
    /// Deletes on-disk media artifacts and marks the incident row IsPurged = true while preserving
    /// its original SequenceNumber, PreviousIncidentHash, and IncidentSignature verbatim, then appends
    /// a new signed TOMBSTONE entry and advances the external chain anchor.
    /// </summary>
    public static async Task<(bool Success, IncidentRecord? Tombstone, string Message)> TombstoneIncidentAsync(
        SysGuardDbContext db,
        string incidentId,
        string deletionReason,
        string? overrideAnchorPath = null,
        byte[]? overrideKey = null,
        string? overrideVaultRoot = null)
    {
        await ChainWriteLock.WaitAsync();
        try
        {
            await using var tx = await db.Database.BeginTransactionAsync();

            var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == incidentId);
            if (incident == null)
            {
                return (false, null, "Incident not found.");
            }
            if (!incident.RecordType.Equals("INCIDENT", StringComparison.OrdinalIgnoreCase))
            {
                return (false, null, "Audit tombstone/binding records cannot be deleted.");
            }
            if (incident.IsPurged)
            {
                return (false, null, "Incident artifacts were already purged via tombstone.");
            }

            // Securely remove on-disk media artifacts within vault boundary
            DeleteIncidentDiskArtifacts(incident, overrideVaultRoot);

            // Mark original row purged WITHOUT altering any signed fields
            incident.IsPurged = true;

            var lastRecord = await db.Incidents
                .OrderByDescending(i => i.SequenceNumber)
                .FirstOrDefaultAsync();

            var tombstone = new IncidentRecord
            {
                Id = $"TOMB_{Guid.NewGuid():N}",
                ProcessName = incident.ProcessName,
                Pid = incident.Pid,
                ParentPid = incident.ParentPid,
                Sha256Hash = incident.Sha256Hash,
                ElevationType = "Audit",
                Timestamp = DateTime.UtcNow,
                AudioStatus = "Purged",
                DiscordDeliveryStatus = "N/A",
                RecordType = "TOMBSTONE",
                TombstoneTargetId = incident.Id,
                DeletionReason = string.IsNullOrWhiteSpace(deletionReason) ? "OPERATOR_AUTHORIZED_DELETION" : deletionReason,
                SequenceNumber = (lastRecord?.SequenceNumber ?? 0) + 1,
                PreviousIncidentHash = lastRecord?.IncidentSignature ?? "GENESIS"
            };
            tombstone.IncidentSignature = ComputeIncidentSignature(tombstone, tombstone.PreviousIncidentHash, overrideKey);

            db.Incidents.Add(tombstone);
            await db.SaveChangesAsync();
            await tx.CommitAsync();

            UpdateChainAnchor(tombstone, overrideAnchorPath, overrideKey);
            return (true, tombstone, $"Incident '{incidentId}' purged with auditable tombstone #{tombstone.SequenceNumber}.");
        }
        finally
        {
            ChainWriteLock.Release();
        }
    }

    public static async Task<int> TombstoneAllIncidentsAsync(
        SysGuardDbContext db,
        string deletionReason,
        string? overrideAnchorPath = null,
        byte[]? overrideKey = null,
        string? overrideVaultRoot = null)
    {
        var activeIds = await db.Incidents
            .Where(i => i.RecordType == "INCIDENT" && !i.IsPurged)
            .OrderBy(i => i.SequenceNumber)
            .Select(i => i.Id)
            .ToListAsync();

        int purgedCount = 0;
        foreach (string id in activeIds)
        {
            var (ok, _, _) = await TombstoneIncidentAsync(db, id, deletionReason, overrideAnchorPath, overrideKey, overrideVaultRoot);
            if (ok) purgedCount++;
        }

        return purgedCount;
    }

    public static async Task<int> ApplyRetentionPolicyAsync(
        SysGuardDbContext db,
        int retentionDays,
        DateTime? utcNowOverride = null,
        string? overrideAnchorPath = null,
        byte[]? overrideKey = null,
        string? overrideVaultRoot = null)
    {
        int clampedDays = Math.Clamp(retentionDays, 1, 365);
        DateTime cutoffUtc = (utcNowOverride ?? DateTime.UtcNow).AddDays(-clampedDays);

        var expiredIds = await db.Incidents
            .Where(i => i.RecordType == "INCIDENT" && !i.IsPurged && i.Timestamp < cutoffUtc)
            .OrderBy(i => i.SequenceNumber)
            .Select(i => i.Id)
            .ToListAsync();

        int purgedCount = 0;
        foreach (string id in expiredIds)
        {
            var (ok, _, _) = await TombstoneIncidentAsync(
                db,
                id,
                $"RETENTION_POLICY_EXPIRED ({clampedDays}d)",
                overrideAnchorPath,
                overrideKey,
                overrideVaultRoot);
            if (ok) purgedCount++;
        }

        return purgedCount;
    }

    private static void DeleteIncidentDiskArtifacts(IncidentRecord incident, string? overrideVaultRoot = null)
    {
        if (!string.IsNullOrEmpty(incident.VaultDirectory) &&
            Directory.Exists(incident.VaultDirectory) &&
            IsPathWithinVault(incident.VaultDirectory, overrideVaultRoot))
        {
            try
            {
                Directory.Delete(incident.VaultDirectory, true);
                return;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Vault] Notice deleting incident folder: {ex.Message}");
            }
        }

        foreach (string path in new[] { incident.ScreenSnapshotPath, incident.WebcamImagePath, incident.AudioFilePath })
        {
            if (!string.IsNullOrWhiteSpace(path) && System.IO.File.Exists(path) && IsPathWithinVault(path, overrideVaultRoot))
            {
                try { System.IO.File.Delete(path); } catch { }
            }
        }
    }

    private static bool IsPathWithinVault(string path, string? overrideVaultRoot = null)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            string fullPath = Path.GetFullPath(path);
            string vaultBase = Path.GetFullPath(overrideVaultRoot ?? PlatformPaths.GetAppDataDirectory())
                .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return fullPath.StartsWith(vaultBase, comparison);
        }
        catch
        {
            return false;
        }
    }

    public static string ComputeIncidentSignature(IncidentRecord record, string previousHash, byte[]? overrideKey = null)
    {
        byte[] key = overrideKey ?? HmacKey;
        if (key == null || key.Length == 0) return "KEY_UNAVAILABLE";

        var sb = new StringBuilder();
        sb.Append($"{record.SequenceNumber}|{record.Id}|{FormatCanonicalUtc(record.Timestamp)}|{record.ProcessName}|{record.Pid}|{record.Sha256Hash}|{previousHash}");

        // Bind media hashes & manifest cryptographically whenever present (preserves backward compatibility when null/empty)
        if (!string.IsNullOrEmpty(record.EvidenceManifestJson))
        {
            sb.Append('|').Append(record.EvidenceManifestJson);
        }

        // Bind tombstone / artifact-binding metadata when non-default
        if (!string.IsNullOrEmpty(record.RecordType) && !record.RecordType.Equals("INCIDENT", StringComparison.Ordinal))
        {
            sb.Append('|').Append(record.RecordType)
              .Append('|').Append(record.TombstoneTargetId ?? string.Empty)
              .Append('|').Append(record.DeletionReason ?? string.Empty);
        }

        using var hmac = new HMACSHA256(key);
        byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(hash);
    }

    private static async Task<(bool Valid, string? Error, string? SnapshotHash, string? WebcamHash, string? AudioHash)> VerifyIncidentMediaArtifactsAsync(
        SysGuardDbContext db,
        IncidentRecord inc,
        byte[]? overrideMediaKey = null)
    {
        if (inc.IsPurged || !inc.RecordType.Equals("INCIDENT", StringComparison.OrdinalIgnoreCase))
        {
            return (true, null, null, null, null);
        }

        string? expectedSnap = null;
        string? expectedCam = null;
        string? expectedAudio = null;

        if (!string.IsNullOrWhiteSpace(inc.EvidenceManifestJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(inc.EvidenceManifestJson);
                if (doc.RootElement.TryGetProperty("snapshotHash", out var s) && s.ValueKind == JsonValueKind.String)
                    expectedSnap = s.GetString();
                if (doc.RootElement.TryGetProperty("webcamHash", out var w) && w.ValueKind == JsonValueKind.String)
                    expectedCam = w.GetString();
                if (doc.RootElement.TryGetProperty("audioHash", out var a) && a.ValueKind == JsonValueKind.String)
                    expectedAudio = a.GetString();
            }
            catch
            {
                return (false, "Corrupt EvidenceManifestJson.", null, null, null);
            }
        }

        // Also check signed ARTIFACT_BINDING records for async audio hashes
        if (string.IsNullOrWhiteSpace(expectedAudio))
        {
            var audioBinding = await db.Incidents.AsNoTracking()
                .Where(r => r.RecordType == "ARTIFACT_BINDING" && r.TombstoneTargetId == inc.Id && r.ProcessName == "ARTIFACT_BINDING:audio")
                .OrderByDescending(r => r.SequenceNumber)
                .FirstOrDefaultAsync();
            if (audioBinding != null && !string.IsNullOrWhiteSpace(audioBinding.Sha256Hash))
            {
                expectedAudio = audioBinding.Sha256Hash;
            }
        }

        string? liveSnap = null;
        string? liveCam = null;
        string? liveAudio = null;

        if (!string.IsNullOrWhiteSpace(expectedSnap))
        {
            var (ok, hashOrErr, _) = EvidenceEncryptionService.ComputeArtifactPlaintextSha256(inc.ScreenSnapshotPath, inc.Id, "snapshot", overrideMediaKey);
            liveSnap = hashOrErr;
            if (!ok || !hashOrErr.Equals(expectedSnap, StringComparison.OrdinalIgnoreCase))
            {
                return (false, $"Snapshot integrity mismatch (expected {expectedSnap}, got {hashOrErr}).", liveSnap, liveCam, liveAudio);
            }
        }

        if (!string.IsNullOrWhiteSpace(expectedCam))
        {
            var (ok, hashOrErr, _) = EvidenceEncryptionService.ComputeArtifactPlaintextSha256(inc.WebcamImagePath, inc.Id, "webcam", overrideMediaKey);
            liveCam = hashOrErr;
            if (!ok || !hashOrErr.Equals(expectedCam, StringComparison.OrdinalIgnoreCase))
            {
                return (false, $"Webcam integrity mismatch (expected {expectedCam}, got {hashOrErr}).", liveSnap, liveCam, liveAudio);
            }
        }

        if (!string.IsNullOrWhiteSpace(expectedAudio))
        {
            var (ok, hashOrErr, _) = EvidenceEncryptionService.ComputeArtifactPlaintextSha256(inc.AudioFilePath, inc.Id, "audio", overrideMediaKey);
            liveAudio = hashOrErr;
            if (!ok || !hashOrErr.Equals(expectedAudio, StringComparison.OrdinalIgnoreCase))
            {
                return (false, $"Audio integrity mismatch (expected {expectedAudio}, got {hashOrErr}).", liveSnap, liveCam, liveAudio);
            }
        }

        return (true, null, liveSnap, liveCam, liveAudio);
    }

    public record ChainVerificationResult(
        int TotalIncidents,
        bool ChainIntact,
        string Status,
        long AnchorLastSequence,
        string? Error,
        List<object> Chain);

    public static async Task<ChainVerificationResult> VerifyIncidentChainCoreAsync(
        SysGuardDbContext db,
        string? overrideAnchorPath = null,
        byte[]? overrideKey = null,
        KeyLifecycleState? overrideKeyState = null,
        string? overrideKeyError = null,
        byte[]? overrideMediaKey = null)
    {
        var keyState = overrideKeyState ?? CurrentKeyLifecycle;
        byte[] key = overrideKey ?? HmacKey;
        if (keyState == KeyLifecycleState.CorruptOrUnavailable || key == null || key.Length == 0)
        {
            return new ChainVerificationResult(
                0,
                false,
                "KEY_DECRYPTION_FAILED",
                0,
                overrideKeyError ?? KeyErrorMessage,
                new List<object>());
        }

        string anchorPath = overrideAnchorPath ?? GetAnchorPath();
        var incidents = await db.Incidents.AsNoTracking().OrderBy(i => i.SequenceNumber).ToListAsync();
        var anchor = ReadChainAnchor(anchorPath, key);
        string previousHash = "GENESIS";
        var chainReport = new List<object>();
        bool chainIntact = true;
        string failureStatus = "VERIFIED_CHAIN_INTEGRITY";
        long expectedSeq = 1;

        if (incidents.Count == 0)
        {
            if (System.IO.File.Exists(anchorPath))
            {
                if (anchor == null)
                {
                    return new ChainVerificationResult(
                        0,
                        false,
                        "ANCHOR_FILE_TAMPERED",
                        0,
                        "External anchor file exists but failed HMAC signature validation.",
                        chainReport);
                }
                if (anchor.LastSequence > 0)
                {
                    return new ChainVerificationResult(
                        0,
                        false,
                        "DATABASE_WIPED_OR_ROLLED_BACK",
                        anchor.LastSequence,
                        $"External signed anchor expects {anchor.LastSequence} incidents, but database table is empty.",
                        chainReport);
                }
            }

            return new ChainVerificationResult(0, true, "VERIFIED_CHAIN_INTEGRITY", 0, null, chainReport);
        }

        foreach (var inc in incidents)
        {
            bool recordValid = true;
            string errorDetail = "";

            // 1. Monotonic contiguous sequence continuity check (detects middle deletion and reordering)
            if (inc.SequenceNumber != expectedSeq)
            {
                chainIntact = false;
                recordValid = false;
                errorDetail = $"Sequence gap/reorder: Expected #{expectedSeq}, found #{inc.SequenceNumber}";
                failureStatus = "SEQUENCE_GAP_OR_REORDER_DETECTED";
            }

            // 2. Stored PreviousIncidentHash consistency check
            if (!string.IsNullOrEmpty(inc.PreviousIncidentHash) &&
                !inc.PreviousIncidentHash.Equals(previousHash, StringComparison.Ordinal))
            {
                chainIntact = false;
                recordValid = false;
                errorDetail = string.IsNullOrEmpty(errorDetail)
                    ? $"PreviousIncidentHash mismatch: stored '{inc.PreviousIncidentHash}', expected '{previousHash}'"
                    : errorDetail;
                if (failureStatus == "VERIFIED_CHAIN_INTEGRITY")
                {
                    failureStatus = "CHAIN_TAMPERING_DETECTED";
                }
            }

            // 3. Cryptographic HMAC signature check (binds payload, manifest hashes, and tombstone metadata)
            string expectedSig = ComputeIncidentSignature(inc, previousHash, key);
            bool sigMatches = !string.IsNullOrEmpty(inc.IncidentSignature) &&
                              CryptographicOperations.FixedTimeEquals(
                                  Encoding.UTF8.GetBytes(inc.IncidentSignature),
                                  Encoding.UTF8.GetBytes(expectedSig));
            if (!sigMatches)
            {
                chainIntact = false;
                recordValid = false;
                errorDetail = string.IsNullOrEmpty(errorDetail) ? "HMAC signature mismatch (tampered payload)" : errorDetail;
                if (failureStatus == "VERIFIED_CHAIN_INTEGRITY")
                {
                    failureStatus = "CHAIN_TAMPERING_DETECTED";
                }
            }

            // 4. On-disk media file cryptographic integrity verification for active (non-purged) incidents
            if (recordValid && !inc.IsPurged && inc.RecordType.Equals("INCIDENT", StringComparison.OrdinalIgnoreCase))
            {
                var (mediaValid, mediaErr, _, _, _) = await VerifyIncidentMediaArtifactsAsync(db, inc, overrideMediaKey);
                if (!mediaValid)
                {
                    chainIntact = false;
                    recordValid = false;
                    errorDetail = $"Media integrity failure: {mediaErr}";
                    if (failureStatus == "VERIFIED_CHAIN_INTEGRITY")
                    {
                        failureStatus = "MEDIA_EVIDENCE_TAMPERED";
                    }
                }
            }

            chainReport.Add(new
            {
                sequenceNumber = inc.SequenceNumber,
                incidentId = inc.Id,
                recordType = inc.RecordType,
                isPurged = inc.IsPurged,
                tombstoneTargetId = inc.TombstoneTargetId,
                deletionReason = inc.DeletionReason,
                processName = inc.ProcessName,
                timestamp = inc.Timestamp,
                previousHash,
                signature = inc.IncidentSignature,
                expectedSignature = expectedSig,
                valid = recordValid,
                error = errorDetail
            });

            previousHash = inc.IncidentSignature ?? expectedSig;
            expectedSeq++;
        }

        // 5. Monotonic anchor checkpoint validation (detects suffix truncation, DB rollback, anchor tampering/rollback/deletion)
        if (System.IO.File.Exists(anchorPath))
        {
            if (anchor == null)
            {
                chainIntact = false;
                failureStatus = "ANCHOR_FILE_TAMPERED: External anchor file HMAC signature validation failed.";
            }
            else if (chainIntact)
            {
                var lastInc = incidents[^1];
                if (anchor.LastSequence > lastInc.SequenceNumber)
                {
                    chainIntact = false;
                    failureStatus = $"CHAIN_SUFFIX_DELETION_DETECTED: External anchor recorded sequence #{anchor.LastSequence}, but database terminates at #{lastInc.SequenceNumber}. Suffix records were deleted!";
                }
                else if (anchor.LastSequence < lastInc.SequenceNumber)
                {
                    chainIntact = false;
                    failureStatus = $"ANCHOR_ROLLBACK_DETECTED: External anchor is stale at sequence #{anchor.LastSequence}, while database has #{lastInc.SequenceNumber}.";
                }
                else if (anchor.LastSignature != lastInc.IncidentSignature)
                {
                    chainIntact = false;
                    failureStatus = "ANCHOR_HEAD_MISMATCH_DETECTED: Final incident signature does not correlate with external protected anchor.";
                }
            }
        }
        else if (incidents.Count > 0)
        {
            chainIntact = false;
            failureStatus = "ANCHOR_FILE_MISSING: Database contains active incidents, but external signed anchor manifest was deleted.";
        }

        return new ChainVerificationResult(
            incidents.Count,
            chainIntact,
            failureStatus,
            anchor?.LastSequence ?? 0,
            chainIntact ? null : failureStatus,
            chainReport);
    }

    [HttpGet("verify-chain")]
    public async Task<IActionResult> VerifyIncidentChain()
    {
        var result = await VerifyIncidentChainCoreAsync(_db);
        if (result.Status == "KEY_DECRYPTION_FAILED")
        {
            return StatusCode(StatusCodes.Status500InternalServerError, new
            {
                totalIncidents = 0,
                chainIntact = false,
                status = result.Status,
                error = result.Error,
                recommendation = "Protected DPAPI keyfile cannot be decrypted under current Windows user context. Restore original user context or key backup."
            });
        }

        return Ok(new
        {
            totalIncidents = result.TotalIncidents,
            chainIntact = result.ChainIntact,
            status = result.Status,
            anchorLastSequence = result.AnchorLastSequence,
            error = result.Error,
            chain = result.Chain
        });
    }

    [HttpDelete("{id}")]
    public async Task<IActionResult> DeleteIncident(string id)
    {
        var (success, tombstone, message) = await TombstoneIncidentAsync(_db, id, "OPERATOR_AUTHORIZED_DELETION");
        if (!success)
        {
            return NotFound(new { success = false, message });
        }

        return Ok(new
        {
            success = true,
            id,
            tombstoneSequence = tombstone?.SequenceNumber,
            message
        });
    }

    [HttpDelete("clear-all")]
    public async Task<IActionResult> ClearAllIncidents()
    {
        int count = await TombstoneAllIncidentsAsync(_db, "OPERATOR_BULK_PURGE");
        return Ok(new
        {
            success = true,
            count,
            message = $"Purged artifacts for {count} incident(s) with auditable tombstones preserving chain integrity."
        });
    }

    [HttpPost("apply-retention")]
    public async Task<IActionResult> ApplyRetentionPolicy()
    {
        var retentionSetting = await _db.Settings.FindAsync("EvidenceRetentionDays");
        int days = int.TryParse(retentionSetting?.Value, out int d) ? d : 30;
        int purged = await ApplyRetentionPolicyAsync(_db, days);
        return Ok(new
        {
            success = true,
            retentionDays = days,
            purgedCount = purged,
            message = $"Retention policy ({days}d) applied: {purged} expired incident(s) tombstoned."
        });
    }
}
