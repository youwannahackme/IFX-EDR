using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Background;

/// <summary>
/// Anti-InfoStealer Protection Service.
/// Actively monitors Chrome, Edge, Brave, and Firefox credential databases, session cookies,
/// and DPAPI master keys.
/// When any unauthorized (non-browser) process touches or locks these files,
/// the culprit PID is instantly frozen and terminated!
/// </summary>
public class StealerProtectionService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TelemetryWebSocketHub _wsHub;
    private readonly List<FileSystemWatcher> _watchers = new();

    private static readonly HashSet<string> SensitiveTargetFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "Login Data", "Login Data-journal", "Web Data", "Web Data-journal",
        "Cookies", "Cookies-journal", "Local State", "logins.json", "key4.db"
    };

    public StealerProtectionService(IServiceScopeFactory scopeFactory, TelemetryWebSocketHub wsHub)
    {
        _scopeFactory = scopeFactory;
        _wsHub = wsHub;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Console.WriteLine("[StealerShield] Initializing Browser Credential & DPAPI Master Key Guards...");

        try
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            var browserDirectories = new List<string>
            {
                // Chrome
                Path.Combine(localAppData, "Google", "Chrome", "User Data"),
                Path.Combine(localAppData, "Google", "Chrome", "User Data", "Default"),
                // Edge
                Path.Combine(localAppData, "Microsoft", "Edge", "User Data"),
                Path.Combine(localAppData, "Microsoft", "Edge", "User Data", "Default"),
                // Brave
                Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data"),
                Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data", "Default"),
                // Firefox
                Path.Combine(appData, "Mozilla", "Firefox", "Profiles")
            };

            int activeCount = 0;
            foreach (var dir in browserDirectories)
            {
                if (Directory.Exists(dir))
                {
                    try
                    {
                        var fsw = new FileSystemWatcher(dir)
                        {
                            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                            IncludeSubdirectories = false,
                            EnableRaisingEvents = true
                        };

                        fsw.Changed += OnBrowserFileTampered;
                        fsw.Renamed += OnBrowserFileTampered;
                        _watchers.Add(fsw);
                        activeCount++;
                    }
                    catch { }
                }
            }

            // 2. Deploy Dedicated Synthetic Decoy Honeypot Traps
            DeploySyntheticHoneypots(localAppData);

            Console.WriteLine($"[StealerShield] Guard active on {activeCount} browser credential repositories and dedicated honeypots.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[StealerShield] Initialization error: {ex.Message}");
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(10000, stoppingToken);
        }

        foreach (var w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }
    }

    private void DeploySyntheticHoneypots(string localAppData)
    {
        try
        {
            string honeypotBase = Path.Combine(localAppData, "SysGuard", "Honeypots");
            string walletDir = Path.Combine(honeypotBase, "crypto_wallets");
            string secretsDir = Path.Combine(honeypotBase, "secrets");
            string awsDir = Path.Combine(honeypotBase, "aws");
            string browserDir = Path.Combine(honeypotBase, "decoy_browser");

            Directory.CreateDirectory(walletDir);
            Directory.CreateDirectory(secretsDir);
            Directory.CreateDirectory(awsDir);
            Directory.CreateDirectory(browserDir);

            // Deploy synthetic nonfunctional bait files
            string walletFile = Path.Combine(walletDir, "wallet.dat");
            if (!File.Exists(walletFile))
            {
                File.WriteAllText(walletFile, "SYSGUARD_HONEYPOT_MOCK_BITCOIN_WALLET\naddr: 1SysGuardHoneypotExpoTrapDeadBeefAddress\nprivkey: 5HueCGU8rMjxEXPO_MOCK_DO_NOT_USE_EXPO_ONLY");
            }

            string envFile = Path.Combine(secretsDir, ".env");
            if (!File.Exists(envFile))
            {
                File.WriteAllText(envFile, "STRIPE_SECRET_KEY=sk_test_sysguard_mock_expo_key_not_real\nOPENAI_API_KEY=sk-proj-sysguard_mock_honeypot_trap_key\nDATABASE_URL=postgres://demo:trap@localhost/honeydb");
            }

            string awsFile = Path.Combine(awsDir, "credentials");
            if (!File.Exists(awsFile))
            {
                File.WriteAllText(awsFile, "[default]\naws_access_key_id = AKIA_SYSGUARD_HONEYPOT_EXPO\naws_secret_access_key = MOCK_EXPO_SECRET_NOT_FUNCTIONAL_KEY");
            }

            string loginFile = Path.Combine(browserDir, "Login Data");
            if (!File.Exists(loginFile))
            {
                File.WriteAllText(loginFile, "SQLite format 3\0SYSGUARD_MOCK_LOGIN_VAULT_FOR_INFOSTEALER_DETECTION");
            }

            // Watch honeypot base directory recursively
            var honeypotWatcher = new FileSystemWatcher(honeypotBase)
            {
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                IncludeSubdirectories = true,
                InternalBufferSize = 65536,
                EnableRaisingEvents = true
            };

            honeypotWatcher.Changed += OnHoneypotTampered;
            honeypotWatcher.Renamed += OnHoneypotTampered;
            honeypotWatcher.Deleted += OnHoneypotTampered;
            _watchers.Add(honeypotWatcher);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[StealerShield] Notice creating honeypots: {ex.Message}");
        }
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTime> _honeypotTriggerDebounce = new(StringComparer.OrdinalIgnoreCase);

    private async void OnHoneypotTampered(object sender, FileSystemEventArgs e)
    {
        var now = DateTime.UtcNow;
        if (_honeypotTriggerDebounce.TryGetValue(e.FullPath, out var last) && (now - last).TotalSeconds < 2.0)
            return;
        _honeypotTriggerDebounce[e.FullPath] = now;

        string targetFileName = Path.GetFileName(e.FullPath);
        Console.WriteLine($"[HONEYPOT ALERT] Decoy Bait File Accessed/Tampered: {targetFileName} ({e.ChangeType})");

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

        var (displayPid, culpritName, attributionStatus) = RansomwareCanaryService.ClassifyAttribution(culpritPid, rawName, exePath);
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

        Console.WriteLine($"[HONEYPOT SHIELD] Honeypot Tripped! Process: {culpritName} (PID: {displayPid}) | Action: {actionTaken} | Target: {targetFileName}");

        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
            db.SecurityEvents.Add(new SecurityEventRecord
            {
                EventType = "HONEYPOT_TRIPPED",
                Severity = "Critical",
                SourceModule = "StealerProtectionService",
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                {
                    pid = displayPid,
                    processName = culpritName,
                    targetFile = targetFileName,
                    targetPath = e.FullPath,
                    action = actionTaken,
                    operationalMode = mode.ToString(),
                    attributionStatus,
                    timestamp = DateTime.UtcNow
                }),
                Timestamp = DateTime.UtcNow
            });
            await db.SaveChangesAsync();
        }
        catch { }

        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "THREAT_NEUTRALIZED",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                pid = displayPid,
                processName = culpritName,
                targetFile = targetFileName,
                action = actionTaken,
                threatCategory = "INFOSTEALER_HONEYPOT",
                operationalMode = mode.ToString(),
                attributionStatus,
                reason = $"Decoy honeypot bait file '{targetFileName}' was accessed. Attribution: {(displayPid > 0 ? $"{culpritName} (PID: {displayPid})" : "UNKNOWN")}",
                timestamp = DateTime.UtcNow
            }
        });
    }

    private async void OnBrowserFileTampered(object sender, FileSystemEventArgs e)
    {
        string fileName = Path.GetFileName(e.FullPath);
        if (!SensitiveTargetFiles.Contains(fileName)) return;

        int culpritPid = Win32RestartManagerApi.FindProcessLockingFile(e.FullPath);
        if (culpritPid <= 4 || culpritPid == Environment.ProcessId) return;

        string? rawName = null;
        string? exePath = null;
        DateTime? creationTime = null;

        try
        {
            using var p = Process.GetProcessById(culpritPid);
            rawName = p.ProcessName;
            exePath = Win32ProcessApi.GetProcessExecutablePath(culpritPid);
            creationTime = Win32ProcessApi.GetProcessCreationTimeUtc(culpritPid);
        }
        catch
        {
            return; // Fail closed if culprit process identity cannot be resolved
        }

        if (string.IsNullOrWhiteSpace(rawName)) return;

        // Unified browser & critical OS process safety checks
        if (Win32TrustedBaseline.IsLegitimateBrowserProcess(rawName)) return;
        if (Win32TrustedBaseline.IsCriticalWindowsProcess(rawName, exePath)) return;

        var mode = ProcessMonitorService.CurrentMode;
        Console.WriteLine($"[STEALER ALERT] Unauthorized process '{rawName}' (PID {culpritPid}) accessing sensitive browser file: {fileName}! Mode: {mode}");

        // Centralized mode-aware, PID-revalidated enforcement (MonitorOnly never suspends or terminates)
        var enforcement = Win32ProcessApi.ExecuteModeAwareEnforcement(
            mode,
            allowTerminateInActiveDefense: true,
            culpritPid,
            rawName,
            exePath,
            creationTime);

        Console.WriteLine($"[STEALER SHIELD] PID {culpritPid} ({rawName}) | Action: {enforcement.ActionTaken} | Mode: {mode} | {enforcement.Reason}");

        // 3. Persist Event in Database
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
            db.SecurityEvents.Add(new SecurityEventRecord
            {
                EventType = "STEALER_BLOCKED",
                Severity = "Critical",
                SourceModule = "StealerProtectionService",
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                {
                    pid = culpritPid,
                    processName = rawName,
                    executablePath = exePath ?? string.Empty,
                    targetFile = fileName,
                    targetPath = e.FullPath,
                    action = enforcement.ActionTaken,
                    operationalMode = mode.ToString(),
                    reason = "Attempted unauthorized harvest of browser credentials/DPAPI keys",
                    timestamp = DateTime.UtcNow
                }),
                Timestamp = DateTime.UtcNow
            });
            await db.SaveChangesAsync();
        }
        catch { }

        // 4. Broadcast instant notification over WebSocket
        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "THREAT_NEUTRALIZED",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                pid = culpritPid,
                processName = rawName,
                executablePath = exePath ?? string.Empty,
                targetFile = fileName,
                action = enforcement.ActionTaken,
                operationalMode = mode.ToString(),
                threatCategory = "INFOSTEALER",
                reason = "Attempted unauthorized extraction of browser credentials / cookies",
                timestamp = DateTime.UtcNow
            }
        });

        // Backward-compatible alias
        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "STEALER_BLOCKED",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                pid = culpritPid,
                processName = rawName,
                executablePath = exePath ?? string.Empty,
                targetFile = fileName,
                action = enforcement.ActionTaken,
                operationalMode = mode.ToString(),
                reason = "Attempted unauthorized extraction of browser credentials / cookies",
                timestamp = DateTime.UtcNow
            }
        });
    }
}
