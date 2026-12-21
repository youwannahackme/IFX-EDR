using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;

namespace SysGuard.Backend.Services.Ai;

/// <summary>
/// Read-only context assembler that extracts minimal, necessary, sanitized security evidence
/// from SysGuard's SQLite database and read-only deterministic engines.
/// NEVER reads or transmits forensic media binaries (images, webcam frames, or audio files).
/// </summary>
public sealed class AiContextAssembler
{
    private const int MaxCorrelatedEvents = 25;

    public sealed record ContextAssemblyOutcome(
        AssembledAiContext? Context,
        string? RejectionCode,
        string? RejectionMessage);

    public static async Task<AssembledAiContext?> AssembleAsync(
        SysGuardDbContext db,
        string? incidentId,
        string? eventId,
        int maxContextChars,
        bool includeLiveContext = true,
        byte[]? overrideMediaKey = null,
        CancellationToken cancellationToken = default)
    {
        var outcome = await AssembleWithOutcomeAsync(
            db, incidentId, eventId, maxContextChars, includeLiveContext, overrideMediaKey, cancellationToken);
        return outcome.Context;
    }

    public static async Task<ContextAssemblyOutcome> AssembleWithOutcomeAsync(
        SysGuardDbContext db,
        string? incidentId,
        string? eventId,
        int maxContextChars,
        bool includeLiveContext = true,
        byte[]? overrideMediaKey = null,
        CancellationToken cancellationToken = default)
    {
        IncidentRecord? targetIncident = null;
        SecurityEventRecord? targetEvent = null;

        if (!string.IsNullOrWhiteSpace(incidentId))
        {
            var rawRow = await db.Incidents.AsNoTracking()
                .FirstOrDefaultAsync(i => i.Id == incidentId.Trim(), cancellationToken);
            if (rawRow == null)
            {
                return new ContextAssemblyOutcome(
                    null,
                    "TARGET_NOT_FOUND",
                    "No matching incident was found in SysGuard's database.");
            }

            if (!string.Equals(rawRow.RecordType, "INCIDENT", StringComparison.OrdinalIgnoreCase))
            {
                return new ContextAssemblyOutcome(
                    null,
                    "TOMBSTONE_NOT_ANALYZABLE",
                    $"Record '{rawRow.Id}' has RecordType '{rawRow.RecordType}' (not 'INCIDENT'). Forensic tombstones and non-incident chain entries cannot be analyzed as active incidents.");
            }

            if (rawRow.IsPurged)
            {
                return new ContextAssemblyOutcome(
                    null,
                    "TOMBSTONE_NOT_ANALYZABLE",
                    $"Incident '{rawRow.Id}' has been purged via auditable tombstone and is no longer analyzable as an active incident.");
            }

            targetIncident = rawRow;
        }
        else if (!string.IsNullOrWhiteSpace(eventId))
        {
            targetEvent = await db.SecurityEvents.AsNoTracking()
                .FirstOrDefaultAsync(e => e.Id == eventId.Trim(), cancellationToken);
            if (targetEvent == null)
            {
                return new ContextAssemblyOutcome(
                    null,
                    "TARGET_NOT_FOUND",
                    "No matching security event was found in SysGuard's database.");
            }

            if (!string.IsNullOrWhiteSpace(targetEvent.IncidentId))
            {
                targetIncident = await db.Incidents.AsNoTracking()
                    .FirstOrDefaultAsync(
                        i => i.Id == targetEvent.IncidentId && i.RecordType == "INCIDENT" && !i.IsPurged,
                        cancellationToken);
            }
        }
        else
        {
            // Default to latest active incident or latest security event if none specified
            targetIncident = await db.Incidents.AsNoTracking()
                .Where(i => i.RecordType == "INCIDENT" && !i.IsPurged)
                .OrderByDescending(i => i.Timestamp)
                .FirstOrDefaultAsync(cancellationToken);

            if (targetIncident == null)
            {
                targetEvent = await db.SecurityEvents.AsNoTracking()
                    .OrderByDescending(e => e.Timestamp)
                    .FirstOrDefaultAsync(cancellationToken);
                if (targetEvent == null)
                {
                    return new ContextAssemblyOutcome(
                        null,
                        "TARGET_NOT_FOUND",
                        "No matching incident or security event was found in SysGuard's database.");
                }
            }
        }

        int secretsRedacted = 0;
        bool injectionDetected = false;
        bool anyTruncated = false;

        string Sanitize(string? raw, int maxLen = 500)
        {
            var r = AiTelemetrySanitizer.SanitizeTelemetryField(raw, maxLen);
            secretsRedacted += r.SecretsRedacted;
            if (r.PromptInjectionDetected) injectionDetected = true;
            if (r.WasTruncated) anyTruncated = true;
            return r.SanitizedText;
        }

        var verifiedFacts = new List<VerifiedFactItem>();
        var engineFindings = new List<DetectionEngineFindingItem>();
        var timeline = new List<GroundedTimelineEntry>();
        var evidenceItems = new List<VerifiedEvidenceItem>();
        var allowedIds = new HashSet<string>(StringComparer.Ordinal);

        string targetId;
        string targetKind;
        DateTime anchorTimeUtc;
        string? filterProcessName = null;

        IncidentRecord? decryptedIncident = null;
        if (targetIncident != null)
        {
            decryptedIncident = VaultController.ProjectDecryptedIncident(targetIncident, overrideMediaKey);
            targetId = string.IsNullOrWhiteSpace(eventId) ? decryptedIncident.Id : eventId!.Trim();
            targetKind = string.IsNullOrWhiteSpace(eventId) ? "INCIDENT" : "SECURITY_EVENT";
            anchorTimeUtc = NormalizeUtc(decryptedIncident.Timestamp);
            filterProcessName = decryptedIncident.ProcessName;

            string safeProc = Sanitize(decryptedIncident.ProcessName, 160);
            string safeParent = Sanitize(decryptedIncident.ParentProcessName, 160);
            string safePath = Sanitize(decryptedIncident.ExecutablePath, 320);
            string safeCmd = Sanitize(decryptedIncident.CommandLine, 600);
            string safeSha = Sanitize(decryptedIncident.Sha256Hash, 80);

            allowedIds.Add(decryptedIncident.Id);
            evidenceItems.Add(new VerifiedEvidenceItem(
                EvidenceId: decryptedIncident.Id,
                Kind: "INCIDENT",
                TimestampUtc: anchorTimeUtc,
                SourceModule: "ForensicVault",
                Severity: decryptedIncident.ElevationType.Equals("FullAdmin", StringComparison.OrdinalIgnoreCase) ? "Critical" : "Warning",
                Summary: $"Incident #{decryptedIncident.SequenceNumber}: {safeProc} (PID {decryptedIncident.Pid}, Elevation={decryptedIncident.ElevationType})"));

            verifiedFacts.Add(new VerifiedFactItem(
                Statement: $"Incident {decryptedIncident.Id} recorded process '{safeProc}' (PID {decryptedIncident.Pid}, Parent '{safeParent}' PID {decryptedIncident.ParentPid}) with elevation '{decryptedIncident.ElevationType}' at {anchorTimeUtc:O}.",
                EvidenceId: decryptedIncident.Id,
                Source: "SQLite.Incidents"));

            if (!string.IsNullOrWhiteSpace(safePath))
            {
                verifiedFacts.Add(new VerifiedFactItem(
                    Statement: $"Executable path: {safePath} | SHA-256: {(string.IsNullOrWhiteSpace(safeSha) ? "Unavailable" : safeSha)}.",
                    EvidenceId: decryptedIncident.Id,
                    Source: "SQLite.Incidents"));
            }

            if (!string.IsNullOrWhiteSpace(safeCmd))
            {
                verifiedFacts.Add(new VerifiedFactItem(
                    Statement: $"Sanitized command line: {safeCmd}",
                    EvidenceId: decryptedIncident.Id,
                    Source: "SQLite.Incidents"));

                // Deterministic LOLBin analysis (never depends on AI)
                var lolFinding = LolBinInspector.Inspect(
                    decryptedIncident.ProcessName,
                    decryptedIncident.ExecutablePath ?? string.Empty,
                    decryptedIncident.CommandLine ?? string.Empty,
                    decryptedIncident.ParentProcessName ?? string.Empty);
                if (lolFinding != null)
                {
                    engineFindings.Add(new DetectionEngineFindingItem(
                        RuleOrDetector: $"LolBinInspector ({lolFinding.RuleId} / {lolFinding.Technique})",
                        Severity: lolFinding.Severity,
                        Details: Sanitize(lolFinding.Summary, 400),
                        EvidenceId: decryptedIncident.Id));
                }
            }

            // Deterministic whitelist lookup
            if (!string.IsNullOrWhiteSpace(decryptedIncident.Sha256Hash))
            {
                bool isWhitelisted = await db.WhitelistedHashes.AsNoTracking()
                    .AnyAsync(w => w.Sha256Hash == decryptedIncident.Sha256Hash, cancellationToken);
                if (isWhitelisted)
                {
                    verifiedFacts.Add(new VerifiedFactItem(
                        Statement: $"Binary hash {safeSha} is present in the operator's SHA-256 process whitelist.",
                        EvidenceId: decryptedIncident.Id,
                        Source: "SQLite.WhitelistedHashes"));
                }
            }

            // Read-only Authenticode signature check if file exists on disk
            if (includeLiveContext && !string.IsNullOrWhiteSpace(decryptedIncident.ExecutablePath) && File.Exists(decryptedIncident.ExecutablePath))
            {
                var sig = Win32SignatureApi.VerifyFile(decryptedIncident.ExecutablePath);
                verifiedFacts.Add(new VerifiedFactItem(
                    Statement: $"WinVerifyTrust Authenticode status on disk: {sig.Status} (Signer: {Sanitize(sig.Signer, 160)}).",
                    EvidenceId: decryptedIncident.Id,
                    Source: "Win32SignatureApi"));

                if (sig.Status is "Unsigned" or "Tampered" or "Revoked" or "Expired" or "Untrusted_Root")
                {
                    engineFindings.Add(new DetectionEngineFindingItem(
                        RuleOrDetector: "Win32SignatureApi.WinVerifyTrust",
                        Severity: sig.Status is "Tampered" or "Revoked" ? "Critical" : "Warning",
                        Details: $"Executable signature status is '{sig.Status}' (Signer: {Sanitize(sig.Signer, 160)}).",
                        EvidenceId: decryptedIncident.Id));
                }
            }

            timeline.Add(new GroundedTimelineEntry(
                TimestampUtc: anchorTimeUtc,
                EvidenceId: decryptedIncident.Id,
                Source: "ForensicVault",
                EventSummary: $"Elevated/Incident execution logged: {safeProc} (PID {decryptedIncident.Pid}, {decryptedIncident.ElevationType})",
                AiContextNote: null,
                IsVerifiedRecord: true));
        }
        else
        {
            targetId = targetEvent!.Id;
            targetKind = "SECURITY_EVENT";
            anchorTimeUtc = NormalizeUtc(targetEvent.Timestamp);
        }

        // Gather correlated SecurityEvents (explicit target event + same IncidentId + ±15 min temporal window)
        var windowStart = anchorTimeUtc.AddMinutes(-15);
        var windowEnd = anchorTimeUtc.AddMinutes(15);

        var relatedEventsQuery = db.SecurityEvents.AsNoTracking().AsQueryable();
        if (decryptedIncident != null)
        {
            string incId = decryptedIncident.Id;
            relatedEventsQuery = relatedEventsQuery.Where(e =>
                e.IncidentId == incId ||
                (e.Timestamp >= windowStart && e.Timestamp <= windowEnd));
        }
        else
        {
            string evtId = targetEvent!.Id;
            relatedEventsQuery = relatedEventsQuery.Where(e =>
                e.Id == evtId ||
                (e.Timestamp >= windowStart && e.Timestamp <= windowEnd));
        }

        var correlatedEvents = await relatedEventsQuery
            .OrderByDescending(e => e.Timestamp)
            .Take(MaxCorrelatedEvents)
            .ToListAsync(cancellationToken);

        // Ensure targetEvent is always included
        if (targetEvent != null && correlatedEvents.All(e => e.Id != targetEvent.Id))
        {
            correlatedEvents.Insert(0, targetEvent);
        }

        var sanitizedEventsForPrompt = new List<object>();

        foreach (var evt in correlatedEvents.OrderBy(e => e.Timestamp))
        {
            DateTime evtTime = NormalizeUtc(evt.Timestamp);
            string safeType = Sanitize(evt.EventType, 80);
            string safeMod = Sanitize(evt.SourceModule, 120);
            string safeSev = Sanitize(evt.Severity, 40);
            string safeDetails = Sanitize(evt.DetailsJson, 500);

            allowedIds.Add(evt.Id);
            evidenceItems.Add(new VerifiedEvidenceItem(
                EvidenceId: evt.Id,
                Kind: "SECURITY_EVENT",
                TimestampUtc: evtTime,
                SourceModule: safeMod,
                Severity: safeSev,
                Summary: $"{safeType} ({safeSev}) from {safeMod}"));

            verifiedFacts.Add(new VerifiedFactItem(
                Statement: $"SecurityEvent {evt.Id} [{safeSev}] type '{safeType}' from '{safeMod}' at {evtTime:O}.",
                EvidenceId: evt.Id,
                Source: "SQLite.SecurityEvents"));

            if (!safeSev.Equals("Info", StringComparison.OrdinalIgnoreCase))
            {
                engineFindings.Add(new DetectionEngineFindingItem(
                    RuleOrDetector: $"{safeMod}:{safeType}",
                    Severity: safeSev,
                    Details: safeDetails,
                    EvidenceId: evt.Id));
            }

            timeline.Add(new GroundedTimelineEntry(
                TimestampUtc: evtTime,
                EvidenceId: evt.Id,
                Source: safeMod,
                EventSummary: $"{safeType} [{safeSev}]: {safeDetails}",
                AiContextNote: null,
                IsVerifiedRecord: true));

            sanitizedEventsForPrompt.Add(new
            {
                evidenceId = evt.Id,
                timestampUtc = evtTime.ToString("O"),
                eventType = safeType,
                severity = safeSev,
                sourceModule = safeMod,
                correlatedIncidentId = evt.IncidentId,
                details = safeDetails
            });
        }

        // Read-only context summary of active firewall rules & cached persistence count (minimal, sanitized)
        int activeFirewallCount = await db.FirewallRules.AsNoTracking().CountAsync(r => r.IsActive, cancellationToken);
        var persistenceMeta = Win32PersistenceApi.LastScanMetadata;

        var promptPayload = new
        {
            target = new { targetId, targetKind },
            allowedEvidenceIds = allowedIds.OrderBy(x => x).ToList(),
            incident = decryptedIncident == null ? null : new
            {
                evidenceId = decryptedIncident.Id,
                sequenceNumber = decryptedIncident.SequenceNumber,
                timestampUtc = anchorTimeUtc.ToString("O"),
                processName = Sanitize(decryptedIncident.ProcessName, 160),
                pid = decryptedIncident.Pid,
                parentProcessName = Sanitize(decryptedIncident.ParentProcessName, 160),
                parentPid = decryptedIncident.ParentPid,
                elevationType = Sanitize(decryptedIncident.ElevationType, 60),
                executablePath = Sanitize(decryptedIncident.ExecutablePath, 320),
                commandLine = Sanitize(decryptedIncident.CommandLine, 600),
                sha256Hash = Sanitize(decryptedIncident.Sha256Hash, 80),
                mediaArtifactsPresent = new
                {
                    hasScreenSnapshot = !string.IsNullOrWhiteSpace(decryptedIncident.ScreenSnapshotPath),
                    hasWebcamImage = !string.IsNullOrWhiteSpace(decryptedIncident.WebcamImagePath),
                    hasLocalAudio = !string.IsNullOrWhiteSpace(decryptedIncident.AudioFilePath) && decryptedIncident.AudioStatus == "Ready"
                }
            },
            correlatedSecurityEvents = sanitizedEventsForPrompt,
            deterministicFindings = engineFindings.Select(f => new
            {
                f.EvidenceId,
                f.RuleOrDetector,
                f.Severity,
                f.Details
            }).ToList(),
            hostContextSummary = new
            {
                activeManagedFirewallRules = activeFirewallCount,
                persistenceLastScanUtc = persistenceMeta?.ScannedAtUtc.ToString("O"),
                filterProcessName = filterProcessName == null ? null : Sanitize(filterProcessName, 120),
                note = "Forensic images/audio and secrets are strictly excluded from AI context."
            }
        };

        string rawJson = JsonSerializer.Serialize(promptPayload, new JsonSerializerOptions { WriteIndented = false });
        var (wrappedBlock, blockTruncated) = AiTelemetrySanitizer.WrapAndBoundTelemetryBlock(rawJson, maxContextChars);
        if (blockTruncated) anyTruncated = true;

        var assembled = new AssembledAiContext(
            TargetId: targetId,
            TargetKind: targetKind,
            VerifiedFacts: verifiedFacts,
            DetectionEngineFindings: engineFindings,
            DeterministicTimeline: timeline.OrderBy(t => t.TimestampUtc).ToList(),
            EvidenceItems: evidenceItems.OrderByDescending(e => e.TimestampUtc).ToList(),
            AllowedEvidenceIds: allowedIds,
            SanitizedPromptBlock: wrappedBlock,
            SecretsRedactedCount: secretsRedacted,
            PromptInjectionDetected: injectionDetected,
            ContextTruncated: anyTruncated,
            ContextCharsSent: wrappedBlock.Length,
            ContextBudgetChars: Math.Clamp(maxContextChars, 2000, 32000));

        return new ContextAssemblyOutcome(assembled, null, null);
    }

    private static DateTime NormalizeUtc(DateTime dt)
    {
        return dt.Kind == DateTimeKind.Local
            ? dt.ToUniversalTime()
            : DateTime.SpecifyKind(dt, DateTimeKind.Utc);
    }
}
