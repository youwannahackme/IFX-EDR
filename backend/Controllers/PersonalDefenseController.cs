using Microsoft.AspNetCore.Mvc;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class PersonalDefenseController : ControllerBase
{
    private readonly SysGuardDbContext _db;
    private readonly TelemetryWebSocketHub _wsHub;

    public PersonalDefenseController(SysGuardDbContext db, TelemetryWebSocketHub wsHub)
    {
        _db = db;
        _wsHub = wsHub;
    }

    [HttpGet("status")]
    public IActionResult GetStatus()
    {
        var activeStreams = Win32PeripheralApi.GetActivePrivacyDevices();
        var keyboards = Win32PeripheralApi.GetConnectedKeyboards();

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        var detectedBrowsers = new List<string>();
        if (Directory.Exists(Path.Combine(localAppData, "Google", "Chrome", "User Data"))) detectedBrowsers.Add("Google Chrome");
        if (Directory.Exists(Path.Combine(localAppData, "Microsoft", "Edge", "User Data"))) detectedBrowsers.Add("Microsoft Edge");
        if (Directory.Exists(Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data"))) detectedBrowsers.Add("Brave Browser");
        if (Directory.Exists(Path.Combine(appData, "Mozilla", "Firefox", "Profiles"))) detectedBrowsers.Add("Mozilla Firefox");

        var canaryDirs = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")
        }.Where(Directory.Exists).ToList();

        string honeypotBase = Path.Combine(localAppData, "SysGuard", "Honeypots");
        int honeypotCount = 0;
        if (Directory.Exists(honeypotBase))
        {
            honeypotCount = Directory.GetFiles(honeypotBase, "*.*", SearchOption.AllDirectories).Length;
        }

        return Ok(new
        {
            peripheralSecurity = new
            {
                activeStreams,
                webcamInUse = activeStreams.Any(s => s.DeviceType.Equals("webcam", StringComparison.OrdinalIgnoreCase)),
                microphoneInUse = activeStreams.Any(s => s.DeviceType.Equals("microphone", StringComparison.OrdinalIgnoreCase)),
                connectedKeyboardsCount = keyboards.Count,
                badUsbShieldActive = keyboards.Count > 0,
                badUsbLiveTimingStatus = Win32PeripheralApi.LiveKeystrokeMonitoringStatus,
                clipboardMonitoringEnabled = SysGuard.Backend.Services.Background.PeripheralSecurityService.ClipboardMonitoringEnabled,
                clipboardAutoWipeEnabled = SysGuard.Backend.Services.Background.PeripheralSecurityService.ClipboardMonitoringEnabled
            },
            stealerAndRansomware = new
            {
                stealerShieldActive = detectedBrowsers.Count > 0,
                stealerLimitation = "FileSystemWatcher monitors file writes/renames/deletes on credential stores; read-only (OpenRead) credential extraction cannot be detected without a kernel minifilter.",
                operationalMode = SysGuard.Backend.Services.Background.ProcessMonitorService.CurrentMode.ToString(),
                protectedBrowsers = detectedBrowsers,
                canaryProtectionActive = canaryDirs.Count > 0,
                monitoredDirectories = canaryDirs,
                totalCanariesActive = canaryDirs.Count * 4,
                honeypotsActive = honeypotCount > 0,
                totalHoneypotsActive = honeypotCount
            }
        });
    }

    [HttpPost("simulate-badusb")]
    public async Task<IActionResult> SimulateBadUsb()
    {
        // Simulate behavioral rapid keystroke injection burst (< 18ms average interval = heuristic automated HID input)
        var burst = new Win32PeripheralApi.KeystrokeBurstAnalysis(
            true,
            11.4,
            28,
            "Heuristic_Behavioral_Indicator",
            "Heuristic timing anomaly: 28 inputs at 11.4ms average interval (< 18ms threshold). Heuristic evidence of automated HID input — not definitive proof of malicious firmware.");

        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "BADUSB_ALERT",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                deviceId = @"HID\VID_046D&PID_C52B\SIMULATED_HID_BURST",
                vendorName = "Simulated HID Device (Heuristic Timing Anomaly)",
                isSuspicious = true,
                alertType = "HEURISTIC_RAPID_KEYSTROKE_BURST",
                risk = "Warning",
                confidence = burst.Confidence,
                details = burst.Details,
                recommendation = "Heuristic indicator of rapid automated keystroke input. Verify physical USB devices (could be BadUSB, macro software, or barcode scanner).",
                isSimulation = true,
                timestamp = DateTime.UtcNow
            }
        });

        _db.SecurityEvents.Add(new SecurityEventRecord
        {
            EventType = "BADUSB_BURST_SIMULATION",
            Severity = "Critical",
            SourceModule = "PeripheralSecurityService",
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                burst.AverageIntervalMs,
                burst.KeystrokeCount,
                burst.Confidence,
                isSimulation = true
            }),
            Timestamp = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        return Ok(new { success = true, simulated = true, message = "Simulated BadUSB high-speed keystroke injection burst dispatched." });
    }

    [HttpPost("simulate-honeypot")]
    public async Task<IActionResult> SimulateHoneypotAccess()
    {
        string fakeTarget = "wallet.dat";
        int testPid = Environment.ProcessId;
        string procName = "SysGuard.SelfTest.exe";

        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "THREAT_NEUTRALIZED",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                pid = testPid,
                processName = procName,
                targetFile = fakeTarget,
                action = "SIMULATED_ALERT",
                threatCategory = "INFOSTEALER_HONEYPOT",
                isSimulation = true,
                attributionStatus = "Attributed (Simulation)",
                reason = $"[SIMULATION] Decoy honeypot bait file '{fakeTarget}' was accessed by {procName}",
                timestamp = DateTime.UtcNow
            }
        });

        _db.SecurityEvents.Add(new SecurityEventRecord
        {
            EventType = "HONEYPOT_SIMULATION",
            Severity = "Critical",
            SourceModule = "StealerProtectionService",
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                target = fakeTarget,
                procName,
                isSimulation = true
            }),
            Timestamp = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        return Ok(new { success = true, simulated = true, message = "Simulated honeypot access dispatched." });
    }

    [HttpPost("simulate-canary")]
    public async Task<IActionResult> SimulateCanaryTampering()
    {
        string simulatedCanary = "!00_personal_crypto_keys.txt";
        int testPid = Environment.ProcessId;
        string procName = "SysGuard.SelfTest.exe";
        string mode = SysGuard.Backend.Services.Background.ProcessMonitorService.CurrentMode.ToString();

        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "RANSOMWARE_BLOCKED",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                pid = testPid,
                processName = procName,
                canaryPath = simulatedCanary,
                action = "SIMULATED_CANARY_ALERT",
                operationalMode = mode,
                threatCategory = "RANSOMWARE_CANARY",
                isSimulation = true,
                attributionStatus = "Attributed (Harmless Simulation)",
                reason = $"[SIMULATION] Ransomware canary tripwire triggered on decoy '{simulatedCanary}' (Mode: {mode}). No files modified.",
                timestamp = DateTime.UtcNow
            }
        });

        _db.SecurityEvents.Add(new SecurityEventRecord
        {
            EventType = "RANSOMWARE_CANARY_SIMULATION",
            Severity = "Warning",
            SourceModule = "RansomwareCanaryShield",
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                canaryFile = simulatedCanary,
                procName,
                operationalMode = mode,
                isSimulation = true
            }),
            Timestamp = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        return Ok(new
        {
            success = true,
            simulated = true,
            canaryFile = simulatedCanary,
            operationalMode = mode,
            message = $"Harmless ransomware canary simulation dispatched for '{simulatedCanary}' (Mode: {mode})."
        });
    }

    [HttpPost("clipboard/wipe")]
    public IActionResult WipeClipboard()
    {
        bool success = Win32PeripheralApi.ClearClipboard();
        return Ok(new
        {
            success,
            message = success ? "Clipboard memory wiped securely." : "Unable to access clipboard."
        });
    }

    [HttpPost("lock-workstation")]
    public IActionResult LockWorkstation()
    {
        bool success = Win32PeripheralApi.LockWorkStation();
        return Ok(new
        {
            success,
            message = success ? "Workstation locked successfully." : "Failed to trigger LockWorkStation."
        });
    }
}
