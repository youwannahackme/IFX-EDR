using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Background;

/// <summary>
/// Autonomous Ransomware Honeypot & Canary Trap Protection Service.
/// Deploys decoy files in Documents and Desktop directories.
/// When any unauthorized process modifies, renames or encrypts a canary file,
/// Restart Manager identifies the culprit PID, which is immediately suspended and killed!
/// </summary>
public class RansomwareCanaryService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TelemetryWebSocketHub _wsHub;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly HashSet<string> _canaryFilePaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTime> _lastTriggerMap = new(StringComparer.OrdinalIgnoreCase);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (long Size, string Sha256)> _canaryBaselines = new(StringComparer.OrdinalIgnoreCase);

    private const string CANARY_HEADER = "SYSGUARD_PROTECTED_CANARY_VAULT_DO_NOT_MODIFY_V1";

    public RansomwareCanaryService(IServiceScopeFactory scopeFactory, TelemetryWebSocketHub wsHub)
    {
        _scopeFactory = scopeFactory;
        _wsHub = wsHub;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Console.WriteLine("[RansomwareShield] Initializing Honeypot Canary Traps...");

        try
        {
            string docsPath = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            string desktopPath = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
            string picturesPath = Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
            string downloadsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");

            var targetDirs = new List<string> { docsPath, desktopPath, picturesPath, downloadsPath }
                .Where(Directory.Exists)
                .Distinct()
                .ToList();

            foreach (var dir in targetDirs)
            {
                string canary1 = Path.Combine(dir, "SysGuard_Canary_Financial_2026.docx");
                string canary2 = Path.Combine(dir, "SysGuard_Canary_PassVault.xlsx");
                string canary3 = Path.Combine(dir, "!00_personal_crypto_keys.txt");
                string canary4 = Path.Combine(dir, "!00_backup_tax_records.pdf");

                DeployCanaryFile(canary1);
                DeployCanaryFile(canary2);
                DeployCanaryFile(canary3);
                DeployCanaryFile(canary4);

                _canaryFilePaths.Add(canary1);
                _canaryFilePaths.Add(canary2);
                _canaryFilePaths.Add(canary3);
                _canaryFilePaths.Add(canary4);

                var fsw = new FileSystemWatcher(dir)
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    IncludeSubdirectories = false,
                    InternalBufferSize = 65536, // 64 KB buffer to avoid InternalBufferOverflowException
                    EnableRaisingEvents = true
                };

                fsw.Changed += OnCanaryTampered;
                fsw.Deleted += OnCanaryTampered;
                fsw.Renamed += OnCanaryTampered;
                fsw.Error += (s, err) =>
                {
                    Console.WriteLine($"[RansomwareShield] FileSystemWatcher buffer overflow/error in {dir}: {err.GetException().Message}. Restarting watcher & reconciling baselines...");
                    try
                    {
                        var watcher = (FileSystemWatcher)s!;
                        watcher.EnableRaisingEvents = false;
                        watcher.EnableRaisingEvents = true;
                        _ = Task.Run(() => ReconcileCanaryFiles());
                    }
                    catch { }
                };

                _watchers.Add(fsw);
            }

            Console.WriteLine($"[RansomwareShield] Active! Monitoring {_canaryFilePaths.Count} canary files across {targetDirs.Count} locations.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[RansomwareShield] Initialization error: {ex.Message}");
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(10000, stoppingToken);

            // Periodic canary integrity audit & lost-event reconciliation
            ReconcileCanaryFiles();
        }

        foreach (var w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }
    }

    public enum CanaryIntegrityStatus
    {
        Intact,
        DeletedOrRenamed,
        SizeAnomaly,
        HashMismatch,
        LockedOrUnreadable
    }

    public static (long Size, string Sha256) ComputeCanaryBaseline(string path)
    {
        byte[] raw = File.ReadAllBytes(path);
        string sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(raw));
        return (raw.Length, sha);
    }

    public static CanaryIntegrityStatus EvaluateCanaryIntegrity(string path, (long Size, string Sha256) baseline)
    {
        if (!File.Exists(path))
        {
            return CanaryIntegrityStatus.DeletedOrRenamed;
        }

        var fi = new FileInfo(path);
        if (fi.Length != baseline.Size)
        {
            return CanaryIntegrityStatus.SizeAnomaly;
        }

        try
        {
            using var fs = File.OpenRead(path);
            using var sha = System.Security.Cryptography.SHA256.Create();
            string liveHash = Convert.ToHexString(sha.ComputeHash(fs));
            return liveHash != baseline.Sha256
                ? CanaryIntegrityStatus.HashMismatch
                : CanaryIntegrityStatus.Intact;
        }
        catch
        {
            return CanaryIntegrityStatus.LockedOrUnreadable;
        }
    }

    public static (int DisplayPid, string ProcessName, string AttributionStatus) ClassifyAttribution(
        int culpritPid,
        string? processName,
        string? exePath)
    {
        if (culpritPid <= 4 || culpritPid == Environment.ProcessId || string.IsNullOrWhiteSpace(processName))
        {
            return (0, "UNKNOWN", "Source Process: UNKNOWN (Instantaneous Encryption / Handle Closed)");
        }

        if (Win32TrustedBaseline.IsCriticalWindowsProcess(processName, exePath) ||
            processName.Equals("searchindexer", StringComparison.OrdinalIgnoreCase) ||
            processName.Equals("msmpeng", StringComparison.OrdinalIgnoreCase) ||
            processName.Equals("explorer", StringComparison.OrdinalIgnoreCase))
        {
            return (0, "UNKNOWN", "Unverified_System_Scanner (Not Attributed)");
        }

        return (culpritPid, processName, "Suspected_Process_Holding_File_Handle");
    }

    private void DeployCanaryFile(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                string seedData = $"{CANARY_HEADER}\nCONFIDENTIAL FINANCIAL AUDIT & CIPHER VAULT KEYS\nSTATIC_INTEGRITY_MARKER=SYSGUARD_CANARY_ACTIVE\nCreated: {DateTime.UtcNow:O}\n";
                File.WriteAllText(path, seedData);
                var fileInfo = new FileInfo(path);
                fileInfo.Attributes |= FileAttributes.Hidden;
            }

            if (File.Exists(path))
            {
                _canaryBaselines[path] = ComputeCanaryBaseline(path);
            }
        }
        catch { }
    }

    private void ReconcileCanaryFiles()
    {
        try
        {
            var now = DateTime.UtcNow;
            foreach (var path in _canaryFilePaths.ToList())
            {
                if (!File.Exists(path))
                {
                    if (!_lastTriggerMap.TryGetValue(path, out var last) || (now - last).TotalSeconds > 10.0)
                    {
                        OnCanaryTampered(this, new FileSystemEventArgs(WatcherChangeTypes.Deleted, Path.GetDirectoryName(path)!, Path.GetFileName(path)));
                    }
                    continue;
                }

                if (!_canaryBaselines.TryGetValue(path, out var baseline)) continue;

                var status = EvaluateCanaryIntegrity(path, baseline);
                if (status != CanaryIntegrityStatus.Intact)
                {
                    if (!_lastTriggerMap.TryGetValue(path, out var last) || (now - last).TotalSeconds > 10.0)
                    {
                        var changeType = status == CanaryIntegrityStatus.DeletedOrRenamed
                            ? WatcherChangeTypes.Deleted
                            : WatcherChangeTypes.Changed;
                        OnCanaryTampered(this, new FileSystemEventArgs(changeType, Path.GetDirectoryName(path)!, Path.GetFileName(path)));
                    }
                }
            }
        }
        catch { }
    }

    private async void OnCanaryTampered(object sender, FileSystemEventArgs e)
    {
        if (!_canaryFilePaths.Contains(e.FullPath)) return;

        // Debounce multi-event triggers on the same file in rapid succession
        var now = DateTime.UtcNow;
        if (_lastTriggerMap.TryGetValue(e.FullPath, out var last) && (now - last).TotalSeconds < 2.0)
        {
            return;
        }
        _lastTriggerMap[e.FullPath] = now;

        Console.WriteLine($"[RANSOMWARE ALERT] Honeypot Canary Tampered: {e.FullPath} ({e.ChangeType})");

        int culpritPid = Win32RestartManagerApi.FindProcessLockingFile(e.FullPath);
        string? rawName = null;
        string? exePath = null;
        DateTime? creationTime = null;
        if (culpritPid > 4 && culpritPid != Environment.ProcessId)
        {
            try
            {
                using var p = Process.GetProcessById(culpritPid);
                rawName = p.ProcessName;
                exePath = Win32ProcessApi.GetProcessExecutablePath(culpritPid);
                creationTime = Win32ProcessApi.GetProcessCreationTimeUtc(culpritPid);
            }
            catch
            {
                culpritPid = 0;
            }
        }

        var (displayPid, culpritName, attributionStatus) = ClassifyAttribution(culpritPid, rawName, exePath);

        string actionTaken;
        var mode = ProcessMonitorService.CurrentMode;

        if (displayPid > 0)
        {
            var enforcement = Win32ProcessApi.ExecuteModeAwareEnforcement(
                mode,
                allowTerminateInActiveDefense: true,
                displayPid,
                culpritName,
                exePath,
                creationTime);
            actionTaken = enforcement.ActionTaken;
        }
        else
        {
            actionTaken = "ALERTED";
            culpritName = "UNKNOWN";
        }

        Console.WriteLine($"[RANSOMWARE SHIELD] Canary Triggered! Process: {culpritName} (PID: {displayPid}) | Action: {actionTaken} | Mode: {mode}");

        // Persist Event in Database
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
            db.SecurityEvents.Add(new SecurityEventRecord
            {
                EventType = "RANSOMWARE_BLOCKED",
                Severity = "Critical",
                SourceModule = "RansomwareCanaryShield",
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                {
                    pid = displayPid,
                    processName = culpritName,
                    canaryPath = e.FullPath,
                    changeType = e.ChangeType.ToString(),
                    action = actionTaken,
                    operationalMode = mode.ToString(),
                    attributionStatus = attributionStatus,
                    timestamp = DateTime.UtcNow
                }),
                Timestamp = DateTime.UtcNow
            });
            await db.SaveChangesAsync();
        }
        catch { }

        // Broadcast notification to WebSocket
        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "THREAT_NEUTRALIZED",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                pid = displayPid,
                processName = culpritName,
                canaryPath = e.FullPath,
                action = actionTaken,
                operationalMode = mode.ToString(),
                threatCategory = "RANSOMWARE",
                attributionStatus = attributionStatus,
                reason = $"Honeypot canary file {e.ChangeType.ToString().ToLowerInvariant()} detected. Attribution: {(displayPid > 0 ? $"{culpritName} (PID: {displayPid})" : "UNKNOWN")}",
                timestamp = DateTime.UtcNow
            }
        });

        // Re-deploy canary file asynchronously
        _ = Task.Run(async () =>
        {
            await Task.Delay(1000);
            DeployCanaryFile(e.FullPath);
        });
    }
}
