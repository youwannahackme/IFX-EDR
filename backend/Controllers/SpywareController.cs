using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class SpywareController : ControllerBase
{
    private readonly SysGuardDbContext _db;
    private readonly TelemetryWebSocketHub _wsHub;

    public SpywareController(SysGuardDbContext db, TelemetryWebSocketHub wsHub)
    {
        _db = db;
        _wsHub = wsHub;
    }

    private async Task<HashSet<string>> GetWhitelistedHashesAsync()
    {
        return await _db.WhitelistedHashes
            .Select(w => w.Sha256Hash)
            .ToHashSetAsync(StringComparer.OrdinalIgnoreCase);
    }

    private static bool IsWhitelistedPath(string? executablePath, HashSet<string> whitelistedHashes)
    {
        if (whitelistedHashes.Count == 0 || string.IsNullOrWhiteSpace(executablePath)) return false;
        string sha = Win32ProcessApi.GetFileSha256(executablePath);
        return !string.IsNullOrEmpty(sha) && whitelistedHashes.Contains(sha);
    }

    [HttpGet]
    public async Task<IActionResult> GetSpywareTelemetry()
    {
        var pidMap = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                pidMap[p.Id] = p.ProcessName;
            }
            catch { }
            finally
            {
                p.Dispose();
            }
        }

        var whitelistedHashes = await GetWhitelistedHashesAsync();
        var keyloggerSuspects = Win32HookApi.ScanRawInputKeyloggers(pidMap)
            .Where(t => !IsWhitelistedPath(t.ExecutablePath, whitelistedHashes))
            .ToList();
        var screenCaptureSuspects = Win32HookApi.ScanScreenCaptureProcesses(pidMap)
            .Where(t => !IsWhitelistedPath(t.ExecutablePath, whitelistedHashes))
            .ToList();
        var memoryThreats = Win32MemoryScannerApi.ScanAllProcessesMemory()
            .Where(t => !IsWhitelistedPath(t.ExecutablePath, whitelistedHashes))
            .ToList();

        return Ok(new
        {
            timestamp = DateTime.UtcNow,
            keyloggers = keyloggerSuspects,
            screenCaptures = screenCaptureSuspects,
            memoryInjections = memoryThreats,
            totalSuspects = keyloggerSuspects.Count + screenCaptureSuspects.Count + memoryThreats.Count,
            capabilities = new
            {
                keyloggerStatus = OperatingSystem.IsLinux() ? "ACTIVE_EVDEV_FD_HEURISTIC" : "LIMITED_USER_MODE_UNSUPPORTED",
                keyloggerLimitation = OperatingSystem.IsLinux()
                    ? "LINUX EVDEV HEURISTIC: Inspects /proc/<pid>/fd for unexpected processes holding /dev/input/event* handles (requires root or CAP_DAC_READ_SEARCH for cross-user processes)."
                    : Win32HookApi.KeyloggerDetectionLimitation,
                keyloggerDetection = OperatingSystem.IsLinux()
                    ? "Inspects /proc/<pid>/fd for unexpected /dev/input/event* handles."
                    : Win32HookApi.KeyloggerDetectionLimitation,
                screenCaptureStatus = "HEURISTIC_NAME_AND_PATH_ONLY",
                screenCaptureLimitation = Win32HookApi.ScreenCaptureDetectionLimitation,
                screenCaptureDetection = Win32HookApi.ScreenCaptureDetectionLimitation,
                memoryScannerStatus = "ACTIVE_HEURISTIC_NO_AUTO_KILL",
                memoryScanner = OperatingSystem.IsLinux()
                    ? "Scans /proc/<pid>/maps and /proc/<pid>/mem for fileless memfd ELF execution, unbacked anonymous ELF headers, deleted-binary mappings, and non-JIT RWX shellcode."
                    : "Scans full x64 user-mode VA space for unbacked PE headers (MZ+PE), non-JIT RWX shellcode, and runtime-modified MEM_IMAGE RWX regions while excluding cryptographically verified JIT/CLR runtimes."
            }
        });
    }

    [HttpGet("memory")]
    public async Task<IActionResult> ScanMemoryThreats()
    {
        var whitelistedHashes = await GetWhitelistedHashesAsync();
        var threats = Win32MemoryScannerApi.ScanAllProcessesMemory()
            .Where(t => !IsWhitelistedPath(t.ExecutablePath, whitelistedHashes))
            .ToList();
        return Ok(threats);
    }

    [HttpPost("test")]
    public async Task<IActionResult> SimulateSpywareDetection([FromQuery] string type = "KEYLOGGER")
    {
        int dummyPid = 8844;
        string threatType = type.ToUpperInvariant() switch
        {
            "SCREEN" => "SCREEN_CAPTURE_ACTIVE",
            "MEMORY" => "PROCESS_HOLLOWING",
            _ => "KEYLOGGER_SUSPECT"
        };
        string processName = type.ToUpperInvariant() switch
        {
            "SCREEN" => "AsyncRAT.Client.exe",
            "MEMORY" => "svchost_hollowed.exe",
            _ => "GlobalKeySniffer.Hook.exe"
        };
        string details = type.ToUpperInvariant() switch
        {
            "SCREEN" => "Active Desktop Screen Scraper & Screen Duplication RAT session flagged",
            "MEMORY" => "Unbacked In-Memory PE Header ('MZ' signature at 0x7FFF00100000) detected. Classical Process Hollowing.",
            _ => "Registered Raw Input device with RIDEV_INPUTSINK (Global Background Keylogger Hook, Target HWND: 0x4A10)"
        };

        var threat = new Win32HookApi.SpywareSuspicion
        {
            Pid = dummyPid,
            ProcessName = processName,
            ExecutablePath = Path.Combine(Path.GetTempPath(), processName),
            ThreatType = threatType,
            Details = details,
            Severity = "Critical",
            DetectedAt = DateTime.UtcNow
        };

        // 1. Broadcast SPYWARE_ALERT
        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "SPYWARE_ALERT",
            Timestamp = DateTime.UtcNow,
            Payload = threat
        });

        // 2. Broadcast INTERACTIVE_WARNING_POPUP to trigger instant popup modal on dashboard
        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "INTERACTIVE_WARNING_POPUP",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                pid = dummyPid,
                processName,
                executablePath = threat.ExecutablePath,
                threatType,
                details,
                severity = "Critical",
                detectedAt = DateTime.UtcNow
            }
        });

        // 3. Persist in database
        try
        {
            _db.SecurityEvents.Add(new SecurityEventRecord
            {
                EventType = threatType,
                Severity = "Critical",
                SourceModule = "SpywareDetectorTest",
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(threat),
                Timestamp = DateTime.UtcNow
            });
            await _db.SaveChangesAsync();
        }
        catch { }

        return Ok(new
        {
            success = true,
            simulatedThreat = threat,
            message = $"Simulated {threatType} triggered. Interactive modal and WebSocket broadcast dispatched."
        });
    }
}

