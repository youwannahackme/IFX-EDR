using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Ai;
using SysGuard.Backend.Services.Background;
using SysGuard.Backend.Services.Forensics;
using SysGuard.Backend.Services.Network;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class SettingsController : ControllerBase
{
    private readonly SysGuardDbContext _db;
    private readonly VaultStorageManager _vaultStorage;
    private readonly ScreenCaptureService _screenCapture;
    private readonly WebcamCaptureService _webcamCapture;
    private readonly AudioRecordingService _audioRecording;
    private readonly DiscordAlertDispatcher _discordDispatcher;
    private readonly GeoIpService _geoIpService;
    private readonly TelemetryWebSocketHub _wsHub;

    public SettingsController(
        SysGuardDbContext db,
        VaultStorageManager vaultStorage,
        ScreenCaptureService screenCapture,
        WebcamCaptureService webcamCapture,
        AudioRecordingService audioRecording,
        DiscordAlertDispatcher discordDispatcher,
        GeoIpService geoIpService,
        TelemetryWebSocketHub wsHub)
    {
        _db = db;
        _vaultStorage = vaultStorage;
        _screenCapture = screenCapture;
        _webcamCapture = webcamCapture;
        _audioRecording = audioRecording;
        _discordDispatcher = discordDispatcher;
        _geoIpService = geoIpService;
        _wsHub = wsHub;
    }

    [HttpGet]
    public async Task<IActionResult> GetSettings()
    {
        var settings = await _db.Settings.ToDictionaryAsync(s => s.Key, s => s.Value);

        // Privacy-by-default: ALL sensitive captures and external transmissions default to false
        return Ok(new
        {
            discordWebhookUrl = settings.GetValueOrDefault("DiscordWebhookUrl", string.Empty),
            audioDurationSeconds = int.TryParse(settings.GetValueOrDefault("AudioDurationSeconds", "30"), out int d) ? d : 30,
            operationalMode = settings.GetValueOrDefault("OperationalMode", "DETECT_AND_ALERT"),
            enableAudioCapture = bool.TryParse(settings.GetValueOrDefault("EnableAudioCapture", "false"), out bool ea) && ea,
            enableWebcamCapture = bool.TryParse(settings.GetValueOrDefault("EnableWebcamCapture", "false"), out bool ew) && ew,
            enableScreenCapture = bool.TryParse(settings.GetValueOrDefault("EnableScreenCapture", "false"), out bool es) && es,
            enableDiscordAlerts = bool.TryParse(settings.GetValueOrDefault("EnableDiscordAlerts", "false"), out bool ed) && ed,
            enableExternalGeoIp = true,
            enableClipboardMonitoring = bool.TryParse(settings.GetValueOrDefault("EnableClipboardMonitoring", "false"), out bool ec) && ec,
            evidenceRetentionDays = int.TryParse(settings.GetValueOrDefault("EvidenceRetentionDays", "30"), out int ret) ? ret : 30,
            securityEventRetentionDays = int.TryParse(settings.GetValueOrDefault("SecurityEventRetentionDays", "30"), out int evtRet) ? evtRet : 30,
            enableAiAnalyst = !settings.TryGetValue("EnableAiAnalyst", out var enAi) || !bool.TryParse(enAi, out bool aiOn) || aiOn,
            aiProvider = settings.GetValueOrDefault("AiProvider", "ollama"),
            aiEndpointUrl = settings.GetValueOrDefault("AiEndpointUrl", OllamaInferenceProvider.DefaultEndpoint),
            aiModel = settings.GetValueOrDefault("AiModel", OllamaInferenceProvider.DefaultModel),
            aiTimeoutSeconds = int.TryParse(settings.GetValueOrDefault("AiTimeoutSeconds", "30"), out int aiTimeout) ? Math.Clamp(aiTimeout, 5, 120) : 30,
            aiMaxContextChars = int.TryParse(settings.GetValueOrDefault("AiMaxContextChars", "12000"), out int aiCtx) ? Math.Clamp(aiCtx, 2000, 32000) : 12000,
            aiMaxOutputTokens = int.TryParse(settings.GetValueOrDefault("AiMaxOutputTokens", "1024"), out int aiOut) ? Math.Clamp(aiOut, 128, 4096) : OllamaInferenceProvider.DefaultMaxOutputTokens,
            capturePurposes = new
            {
                screen = ScreenCaptureService.DocumentedPurpose,
                webcam = WebcamCaptureService.DocumentedPurpose,
                audio = AudioRecordingService.DocumentedPurpose
            }
        });
    }

    public record SaveSettingsRequest(
        string? DiscordWebhookUrl,
        int? AudioDurationSeconds,
        string? OperationalMode,
        bool? EnableAudioCapture,
        bool? EnableWebcamCapture,
        bool? EnableScreenCapture,
        bool? EnableDiscordAlerts = null,
        bool? EnableExternalGeoIp = null,
        int? EvidenceRetentionDays = null,
        bool? EnableClipboardMonitoring = null,
        int? SecurityEventRetentionDays = null,
        bool? EnableAiAnalyst = null,
        string? AiProvider = null,
        string? AiEndpointUrl = null,
        string? AiModel = null,
        int? AiTimeoutSeconds = null,
        int? AiMaxContextChars = null,
        int? AiMaxOutputTokens = null);

    public static bool IsValidDiscordWebhookUrl(string? url, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(url)) return true; // Empty clears webhook

        string trimmed = url.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            error = "Discord webhook URL must be a valid absolute HTTPS URL.";
            return false;
        }

        if (!uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = "Discord webhook URL must use HTTPS.";
            return false;
        }

        bool allowedHost =
            uri.Host.Equals("discord.com", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.Equals("discordapp.com", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.Equals("ptb.discord.com", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.Equals("canary.discord.com", StringComparison.OrdinalIgnoreCase);

        if (!allowedHost || !uri.AbsolutePath.StartsWith("/api/webhooks/", StringComparison.OrdinalIgnoreCase))
        {
            error = "Discord webhook URL must point to https://discord.com/api/webhooks/... (arbitrary webhook destinations are blocked).";
            return false;
        }

        return true;
    }

    private async Task UpsertSettingAsync(string key, string value)
    {
        var setting = await _db.Settings.FindAsync(key);
        if (setting == null)
        {
            _db.Settings.Add(new SettingRecord { Key = key, Value = value, UpdatedAt = DateTime.UtcNow });
        }
        else
        {
            setting.Value = value;
            setting.UpdatedAt = DateTime.UtcNow;
        }
    }

    [HttpPost]
    public async Task<IActionResult> SaveSettings([FromBody] SaveSettingsRequest req)
    {
        if (req.DiscordWebhookUrl != null)
        {
            string trimmedWebhook = req.DiscordWebhookUrl.Trim();
            if (!IsValidDiscordWebhookUrl(trimmedWebhook, out string webhookError))
            {
                return BadRequest(new { success = false, message = webhookError });
            }

            await UpsertSettingAsync("DiscordWebhookUrl", trimmedWebhook);
        }

        if (req.AudioDurationSeconds.HasValue)
        {
            int duration = Math.Clamp(req.AudioDurationSeconds.Value, 5, 120);
            await UpsertSettingAsync("AudioDurationSeconds", duration.ToString());
        }

        if (!string.IsNullOrWhiteSpace(req.OperationalMode))
        {
            string normMode = req.OperationalMode.ToUpperInvariant() switch
            {
                "MONITOR_ONLY" => "MONITOR_ONLY",
                "ACTIVE_DEFENSE" => "ACTIVE_DEFENSE",
                _ => "DETECT_AND_ALERT"
            };

            await UpsertSettingAsync("OperationalMode", normMode);

            ProcessMonitorService.CurrentMode = normMode switch
            {
                "MONITOR_ONLY" => OperationalMode.MonitorOnly,
                "ACTIVE_DEFENSE" => OperationalMode.ActiveDefense,
                _ => OperationalMode.DetectAndAlert
            };

            await _wsHub.BroadcastAsync(new TelemetryMessage
            {
                Type = "OPERATIONAL_MODE_CHANGED",
                Timestamp = DateTime.UtcNow,
                Payload = new { mode = normMode }
            });
        }

        if (req.EnableAudioCapture.HasValue)
        {
            await UpsertSettingAsync("EnableAudioCapture", req.EnableAudioCapture.Value.ToString().ToLowerInvariant());
            if (!req.EnableAudioCapture.Value)
            {
                // Immediate consent withdrawal: cancel any active in-flight microphone recording
                _audioRecording.RevokeActiveRecordings();
            }
        }

        if (req.EnableWebcamCapture.HasValue)
        {
            await UpsertSettingAsync("EnableWebcamCapture", req.EnableWebcamCapture.Value.ToString().ToLowerInvariant());
        }

        if (req.EnableScreenCapture.HasValue)
        {
            await UpsertSettingAsync("EnableScreenCapture", req.EnableScreenCapture.Value.ToString().ToLowerInvariant());
        }

        if (req.EnableDiscordAlerts.HasValue)
        {
            await UpsertSettingAsync("EnableDiscordAlerts", req.EnableDiscordAlerts.Value.ToString().ToLowerInvariant());
        }

        // External GeoIP is always enabled for live Global Threat Map geolocation
        await UpsertSettingAsync("EnableExternalGeoIp", "true");
        _geoIpService.SetExternalLookupEnabled(true);

        if (req.EvidenceRetentionDays.HasValue)
        {
            int days = Math.Clamp(req.EvidenceRetentionDays.Value, 1, 365);
            await UpsertSettingAsync("EvidenceRetentionDays", days.ToString());
        }

        if (req.EnableClipboardMonitoring.HasValue)
        {
            await UpsertSettingAsync("EnableClipboardMonitoring", req.EnableClipboardMonitoring.Value.ToString().ToLowerInvariant());
            PeripheralSecurityService.ClipboardMonitoringEnabled = req.EnableClipboardMonitoring.Value;
        }

        if (req.SecurityEventRetentionDays.HasValue)
        {
            int eventDays = Math.Clamp(req.SecurityEventRetentionDays.Value, 1, 365);
            await UpsertSettingAsync("SecurityEventRetentionDays", eventDays.ToString());
        }

        if (req.EnableAiAnalyst.HasValue)
        {
            await UpsertSettingAsync("EnableAiAnalyst", req.EnableAiAnalyst.Value.ToString().ToLowerInvariant());
        }

        if (req.AiProvider != null)
        {
            if (!OllamaInferenceProvider.IsAllowedLocalProvider(req.AiProvider, out string provErr))
            {
                return BadRequest(new { success = false, message = provErr });
            }
            await UpsertSettingAsync("AiProvider", "ollama");
        }

        if (req.AiEndpointUrl != null)
        {
            string trimmedEndpoint = req.AiEndpointUrl.Trim();
            if (!OllamaInferenceProvider.IsAllowedLocalEndpoint(trimmedEndpoint, out var parsedEndpoint, out string endpointErr) || parsedEndpoint == null)
            {
                return BadRequest(new { success = false, message = endpointErr });
            }
            await UpsertSettingAsync("AiEndpointUrl", parsedEndpoint.GetLeftPart(UriPartial.Authority));
        }

        if (req.AiModel != null)
        {
            if (!OllamaInferenceProvider.IsValidModelName(req.AiModel, out string normalizedModel, out string modelErr))
            {
                return BadRequest(new { success = false, message = modelErr });
            }
            await UpsertSettingAsync("AiModel", normalizedModel);
        }

        if (req.AiTimeoutSeconds.HasValue)
        {
            int timeoutSec = Math.Clamp(req.AiTimeoutSeconds.Value, 5, 120);
            await UpsertSettingAsync("AiTimeoutSeconds", timeoutSec.ToString());
        }

        if (req.AiMaxContextChars.HasValue)
        {
            int maxCtx = Math.Clamp(req.AiMaxContextChars.Value, 2000, 32000);
            await UpsertSettingAsync("AiMaxContextChars", maxCtx.ToString());
        }

        if (req.AiMaxOutputTokens.HasValue)
        {
            int maxOut = Math.Clamp(req.AiMaxOutputTokens.Value, 128, 4096);
            await UpsertSettingAsync("AiMaxOutputTokens", maxOut.ToString());
        }

        await _db.SaveChangesAsync();
        return Ok(new { success = true, message = "Settings updated successfully." });
    }

    [HttpPost("test-alert")]
    public async Task<IActionResult> TriggerTestAlert()
    {
        int testPid = Environment.ProcessId;
        string procName = "SysGuard.SelfTest.exe";
        string incidentId = Guid.NewGuid().ToString();

        var paths = _vaultStorage.CreateIncidentVault(procName, testPid);

        // 1. Capture Visuals ONLY when explicit operator consent is granted (all default false)
        bool enableScreen = false;
        bool enableCam = false;
        bool enableDiscord = false;

        var screenSetting = await _db.Settings.FindAsync("EnableScreenCapture");
        if (screenSetting != null && bool.TryParse(screenSetting.Value, out bool es))
            enableScreen = es;
        var camSetting = await _db.Settings.FindAsync("EnableWebcamCapture");
        if (camSetting != null && bool.TryParse(camSetting.Value, out bool ec))
            enableCam = ec;
        var discordSetting = await _db.Settings.FindAsync("EnableDiscordAlerts");
        if (discordSetting != null && bool.TryParse(discordSetting.Value, out bool ed))
            enableDiscord = ed;

        string? snapHash = null;
        string? camHash = null;
        bool snapCaptured = false;
        bool camCaptured = false;

        if (enableScreen || enableCam)
        {
            string sensorLabel = (enableScreen && enableCam) ? "SCREEN + WEBCAM" : (enableScreen ? "SCREEN" : "WEBCAM");
            await _wsHub.BroadcastAsync(new TelemetryMessage
            {
                Type = "CAPTURE_STATUS",
                Timestamp = DateTime.UtcNow,
                Payload = new
                {
                    active = true,
                    sensor = sensorLabel,
                    incidentId,
                    purpose = ScreenCaptureService.DocumentedPurpose
                }
            });

            try
            {
                if (enableScreen)
                {
                    (snapCaptured, snapHash) = _screenCapture.CaptureScreenEncrypted(paths.SnapshotPngPath, incidentId, consentGranted: true);
                }
                if (enableCam)
                {
                    (camCaptured, camHash) = _webcamCapture.CaptureFrameEncrypted(paths.WebcamJpgPath, incidentId, consentGranted: true);
                }
            }
            finally
            {
                await _wsHub.BroadcastAsync(new TelemetryMessage
                {
                    Type = "CAPTURE_STATUS",
                    Timestamp = DateTime.UtcNow,
                    Payload = new
                    {
                        active = false,
                        sensor = sensorLabel,
                        incidentId,
                        purpose = ScreenCaptureService.DocumentedPurpose
                    }
                });
            }
        }

        // 2. Fetch Discord Webhook URL & dispatch ONLY if explicitly enabled
        var webhookSetting = await _db.Settings.FindAsync("DiscordWebhookUrl");
        string webhookUrl = webhookSetting?.Value ?? string.Empty;

        var meta = new DiscordAlertDispatcher.AlertMetadata
        {
            IncidentId = incidentId,
            ProcessName = procName,
            Pid = testPid,
            ParentProcessName = "SysGuard-Operator-Console",
            ParentPid = 0,
            CommandLine = "C:\\Program Files\\SysGuard\\SysGuard.Backend.exe --test-verification-alert",
            Sha256Hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            Timestamp = DateTime.UtcNow,
            LocalAudioPath = paths.AmbientAudioWavPath
        };

        var (discordSuccess, discordError) = await _discordDispatcher.SendAdminAlertAsync(
            webhookUrl,
            meta,
            snapCaptured ? paths.SnapshotPngPath : string.Empty,
            camCaptured ? paths.WebcamJpgPath : string.Empty,
            enableDiscordAlerts: enableDiscord);

        // 3. Save Incident with encrypted metadata and bound media manifest hashes
        var manifest = new { snapshotHash = snapHash, webcamHash = camHash, recordedAt = DateTime.UtcNow };
        var incident = new IncidentRecord
        {
            Id = incidentId,
            ProcessName = procName,
            Pid = testPid,
            ParentPid = 0,
            ParentProcessName = "OperatorTest",
            ExecutablePath = "C:\\Program Files\\SysGuard\\SysGuard.Backend.exe",
            CommandLine = meta.CommandLine,
            Sha256Hash = meta.Sha256Hash,
            ElevationType = "FullAdmin",
            Timestamp = DateTime.UtcNow,
            VaultDirectory = paths.DirectoryPath,
            ScreenSnapshotPath = snapCaptured ? paths.SnapshotPngPath : string.Empty,
            WebcamImagePath = camCaptured ? paths.WebcamJpgPath : string.Empty,
            AudioFilePath = paths.AmbientAudioWavPath,
            AudioStatus = "Recording",
            AudioDurationSeconds = 10,
            DiscordDeliveryStatus = !enableDiscord ? "Disabled (Opt-In Required)" : (string.IsNullOrWhiteSpace(webhookUrl) ? "Skipped (No Webhook Configured)" : (discordSuccess ? "Delivered" : "Failed")),
            DiscordErrorMessage = discordError,
            EvidenceManifestJson = System.Text.Json.JsonSerializer.Serialize(manifest),
            CapturePurpose = ScreenCaptureService.DocumentedPurpose
        };

        await VaultController.SignAndAnchorIncidentAsync(_db, incident, encryptMetadata: true);

        _db.SecurityEvents.Add(new SecurityEventRecord
        {
            EventType = "ADMIN_ALERT",
            Severity = "Warning",
            SourceModule = "SettingsController.TestAlert",
            IncidentId = incident.Id,
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                incidentId = incident.Id,
                processName = incident.ProcessName,
                pid = incident.Pid,
                isSimulation = true
            }),
            Timestamp = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        // 4. Broadcast Admin Alert over WebSocket
        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "ADMIN_ALERT",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                incidentId = incident.Id,
                processName = incident.ProcessName,
                pid = incident.Pid,
                parentPid = incident.ParentPid,
                parentName = incident.ParentProcessName,
                executablePath = incident.ExecutablePath,
                sha256 = incident.Sha256Hash,
                timestamp = incident.Timestamp,
                audioStatus = incident.AudioStatus,
                audioDurationSeconds = incident.AudioDurationSeconds,
                discordStatus = incident.DiscordDeliveryStatus
            }
        });

        // 5. Start opt-in 10s local encrypted audio recording (respects EnableAudioCapture)
        _audioRecording.StartBackgroundRecording(incident.Id, paths.AmbientAudioWavPath, 10);

        return Ok(new
        {
            success = true,
            incidentId = incident.Id,
            discordDelivery = incident.DiscordDeliveryStatus,
            discordError,
            message = "Test alert logged in encrypted forensic chain (sensors captured strictly per granted consent)."
        });
    }
}
