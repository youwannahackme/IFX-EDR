using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class ThreatDefenseController : ControllerBase
{
    private readonly SysGuardDbContext _db;
    private readonly TelemetryWebSocketHub _wsHub;

    public ThreatDefenseController(SysGuardDbContext db, TelemetryWebSocketHub wsHub)
    {
        _db = db;
        _wsHub = wsHub;
    }

    public class DecisionRequest
    {
        public int Pid { get; set; }
        public string Action { get; set; } = "KILL"; // KILL, RESUME, WHITELIST
        public string? ExecutablePath { get; set; }
        public string? ThreatType { get; set; }
    }

    [HttpPost("decision")]
    public async Task<IActionResult> HandleDecision([FromBody] DecisionRequest req)
    {
        if (PlatformPaths.IsSystemOrKernelPid(req.Pid))
        {
            return BadRequest(new { success = false, message = "Invalid PID" });
        }

        string actionUpper = req.Action.ToUpperInvariant();

        switch (actionUpper)
        {
            case "KILL":
                string killProcName = string.Empty;
                string? killExePath = req.ExecutablePath;
                DateTime? killCreationTime = null;
                try
                {
                    using var p = System.Diagnostics.Process.GetProcessById(req.Pid);
                    killProcName = p.ProcessName;
                    killExePath ??= Win32ProcessApi.GetProcessExecutablePath(req.Pid);
                    killCreationTime = Win32ProcessApi.GetProcessCreationTimeUtc(req.Pid);
                }
                catch { }

                bool killed = Win32ProcessApi.SafeKillProcess(req.Pid, killProcName, killExePath, killCreationTime, out string killMsg);
                if (!killed)
                {
                    return BadRequest(new { success = false, action = "BLOCKED", pid = req.Pid, message = killMsg });
                }

                await _wsHub.BroadcastAsync(new TelemetryMessage
                {
                    Type = "THREAT_DECISION_EXECUTED",
                    Timestamp = DateTime.UtcNow,
                    Payload = new { pid = req.Pid, action = "KILLED", success = killed, message = killMsg }
                });
                return Ok(new { success = true, action = "KILLED", pid = req.Pid, killed, message = killMsg });

            case "RESUME":
            case "ALLOW":
                bool resumed = Win32ProcessApi.ResumeProcess(req.Pid);
                await _wsHub.BroadcastAsync(new TelemetryMessage
                {
                    Type = "THREAT_DECISION_EXECUTED",
                    Timestamp = DateTime.UtcNow,
                    Payload = new { pid = req.Pid, action = "RESUMED", success = resumed }
                });
                return Ok(new { success = true, action = "RESUMED", pid = req.Pid, resumed });

            case "WHITELIST":
                string hash = string.Empty;
                if (!string.IsNullOrEmpty(req.ExecutablePath))
                {
                    hash = Win32ProcessApi.GetFileSha256(req.ExecutablePath);
                }
                else
                {
                    string path = Win32ProcessApi.GetProcessExecutablePath(req.Pid);
                    hash = Win32ProcessApi.GetFileSha256(path);
                }

                if (!string.IsNullOrEmpty(hash))
                {
                    await Win32ProcessApi.AddHashToWhitelistAsync(
                        _db,
                        hash,
                        Path.GetFileName(req.ExecutablePath ?? "Process"),
                        $"Whitelisted via ThreatDefense interactive prompt ({req.ThreatType ?? "User approved"})");
                }

                Win32ProcessApi.ResumeProcess(req.Pid);
                await _wsHub.BroadcastAsync(new TelemetryMessage
                {
                    Type = "THREAT_DECISION_EXECUTED",
                    Timestamp = DateTime.UtcNow,
                    Payload = new { pid = req.Pid, action = "WHITELISTED", hash }
                });
                return Ok(new { success = true, action = "WHITELISTED", pid = req.Pid, hash });

            default:
                return BadRequest(new { success = false, message = "Unsupported action" });
        }
    }

    [HttpGet("status")]
    public IActionResult GetShieldStatus()
    {
        return Ok(new
        {
            autoKillRansomware = true,
            parentChildDefense = true,
            interactiveWarningPopups = true,
            antiTamperDacl = true,
            honeypotCanariesActive = true,
            engine = "SysGuard God-Level Autonomous EDR v2.5"
        });
    }
}
