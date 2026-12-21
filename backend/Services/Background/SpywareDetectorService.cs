using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Background;

public class SpywareDetectorService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TelemetryWebSocketHub _wsHub;
    private readonly HashSet<int> _flaggedPids = new();

    public SpywareDetectorService(IServiceScopeFactory scopeFactory, TelemetryWebSocketHub wsHub)
    {
        _scopeFactory = scopeFactory;
        _wsHub = wsHub;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Console.WriteLine("[SpywareDetector] Keylogger and Screen RAT heuristic engine started.");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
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

                // 1. Scan for Raw Input Keylogger hooks
                var keyloggerThreats = Win32HookApi.ScanRawInputKeyloggers(pidMap);

                // 2. Scan for Screen Capture / RAT processes
                var screenThreats = Win32HookApi.ScanScreenCaptureProcesses(pidMap);

                // 3. Scan for In-Memory Process Hollowing & Unbacked RWX Shellcode
                var memoryThreats = Win32MemoryScannerApi.ScanAllProcessesMemory();
                var convertedMemThreats = memoryThreats.Select(mt => new Win32HookApi.SpywareSuspicion
                {
                    Pid = mt.Pid,
                    ProcessName = mt.ProcessName,
                    ExecutablePath = mt.ExecutablePath,
                    ThreatType = mt.ThreatType,
                    Details = mt.Details,
                    Severity = mt.Severity,
                    DetectedAt = mt.DetectedAt
                });

                var allThreats = keyloggerThreats.Concat(screenThreats).Concat(convertedMemThreats).ToList();

                // Clean up terminated processes from flagged set
                _flaggedPids.RemoveWhere(pid => !pidMap.ContainsKey(pid));

                using var scope = _scopeFactory.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
                var whitelistedHashes = await db.WhitelistedHashes
                    .Select(w => w.Sha256Hash)
                    .ToHashSetAsync(StringComparer.OrdinalIgnoreCase);

                foreach (var threat in allThreats)
                {
                    if (!string.IsNullOrEmpty(threat.ExecutablePath))
                    {
                        string sha = Win32ProcessApi.GetFileSha256(threat.ExecutablePath);
                        if (!string.IsNullOrEmpty(sha) && whitelistedHashes.Contains(sha))
                        {
                            continue; // Suppressed by personal operator whitelist
                        }
                    }

                    if (!_flaggedPids.Contains(threat.Pid))
                    {
                        _flaggedPids.Add(threat.Pid);

                        bool isInjectedMemory = threat.ThreatType.Contains("HOLLOWING", StringComparison.OrdinalIgnoreCase) ||
                                                threat.ThreatType.Contains("RWX", StringComparison.OrdinalIgnoreCase) ||
                                                threat.ThreatType.Contains("MAPPED_UNBACKED_PE", StringComparison.OrdinalIgnoreCase) ||
                                                threat.ThreatType.Contains("INJECTED", StringComparison.OrdinalIgnoreCase);

                        var mode = ProcessMonitorService.CurrentMode;
                        DateTime? creationTime = Win32ProcessApi.GetProcessCreationTimeUtc(threat.Pid);

                        // Module 2 Safety Policy: NEVER auto-terminate a process based solely on a
                        // suspicious memory-region or process-name heuristic. Use centralized Phase 1
                        // enforcement with allowTerminateInActiveDefense = false (MonitorOnly alerts only;
                        // DetectAndAlert/ActiveDefense suspends pending operator review).
                        var enforcement = Win32ProcessApi.ExecuteModeAwareEnforcement(
                            mode,
                            allowTerminateInActiveDefense: false,
                            threat.Pid,
                            threat.ProcessName,
                            threat.ExecutablePath,
                            creationTime);

                        await _wsHub.BroadcastAsync(new TelemetryMessage
                        {
                            Type = "INTERACTIVE_WARNING_POPUP",
                            Timestamp = DateTime.UtcNow,
                            Payload = new
                            {
                                pid = threat.Pid,
                                processName = threat.ProcessName,
                                executablePath = threat.ExecutablePath,
                                threatType = threat.ThreatType,
                                details = $"{threat.Details} | {enforcement.Reason}",
                                severity = threat.Severity,
                                action = enforcement.ActionTaken,
                                operationalMode = mode.ToString(),
                                isMemoryHeuristic = isInjectedMemory,
                                detectedAt = threat.DetectedAt
                            }
                        });

                        // Broadcast SPYWARE_ALERT
                        await _wsHub.BroadcastAsync(new TelemetryMessage
                        {
                            Type = "SPYWARE_ALERT",
                            Timestamp = DateTime.UtcNow,
                            Payload = threat
                        });

                        // Persist in SecurityEvents table
                        db.SecurityEvents.Add(new SecurityEventRecord
                        {
                            EventType = threat.ThreatType,
                            Severity = threat.Severity,
                            SourceModule = "SpywareDetector",
                            DetailsJson = System.Text.Json.JsonSerializer.Serialize(threat),
                            Timestamp = DateTime.UtcNow
                        });
                        await db.SaveChangesAsync();
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[SpywareDetector] Scan error: {ex.Message}");
            }

            await Task.Delay(4000, stoppingToken);
        }
    }
}

