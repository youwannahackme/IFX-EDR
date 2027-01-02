using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Background;

public class PersistenceMonitorService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TelemetryWebSocketHub _wsHub;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly HashSet<string> _knownRegistryEntries = new(StringComparer.OrdinalIgnoreCase);

    public PersistenceMonitorService(IServiceScopeFactory scopeFactory, TelemetryWebSocketHub wsHub)
    {
        _scopeFactory = scopeFactory;
        _wsHub = wsHub;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (OperatingSystem.IsLinux())
        {
            Console.WriteLine("[PersistenceMonitor] Starting Linux systemd, cron, XDG autostart, and ld.so.preload surveillance...");
            SnapshotLinuxPersistenceFiles();
            SetupLinuxPersistenceWatchers();

            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(10000, stoppingToken);
                CheckLinuxPersistenceMutations();
            }
        }
        else if (OperatingSystem.IsWindows())
        {
            Console.WriteLine("[PersistenceMonitor] Starting Registry and Startup folder surveillance...");

            // 1. Initial snapshot of Run keys
            SnapshotRunKeys();

            // 2. Setup FileSystemWatcher on Startup directories
            SetupStartupFolderWatchers();

            // 3. Periodic registry check loop
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(10000, stoppingToken);
                CheckRegistryMutations();
            }
        }

        foreach (var w in _watchers)
        {
            w.Dispose();
        }
    }

    private void SnapshotLinuxPersistenceFiles()
    {
        try
        {
            foreach (string path in GetWatchedLinuxFiles())
            {
                if (File.Exists(path))
                {
                    foreach (string line in File.ReadLines(path))
                    {
                        string trimmed = line.Trim();
                        if (!string.IsNullOrEmpty(trimmed) && !trimmed.StartsWith('#'))
                        {
                            _knownRegistryEntries.Add($"{path}::{trimmed}");
                        }
                    }
                }
            }
        }
        catch { }
    }

    private void CheckLinuxPersistenceMutations()
    {
        try
        {
            foreach (string path in GetWatchedLinuxFiles())
            {
                if (!File.Exists(path)) continue;
                foreach (string line in File.ReadLines(path))
                {
                    string trimmed = line.Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#')) continue;
                    string entry = $"{path}::{trimmed}";
                    if (!_knownRegistryEntries.Contains(entry))
                    {
                        _knownRegistryEntries.Add(entry);
                        string tag = path.Equals("/etc/ld.so.preload", StringComparison.Ordinal)
                            ? "LINUX_LD_PRELOAD_HOOK"
                            : "LINUX_PERSISTENCE_CONFIG";
                        _ = NotifyPersistenceAttempt(tag, Path.GetFileName(path), trimmed, path);
                    }
                }
            }
        }
        catch { }
    }

    private static IEnumerable<string> GetWatchedLinuxFiles()
    {
        yield return "/etc/ld.so.preload";
        yield return "/etc/crontab";

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            yield return Path.Combine(home, ".ssh", "authorized_keys");
        }
    }

    private void SetupLinuxPersistenceWatchers()
    {
        try
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string xdgConfig = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } cfg
                ? cfg.Trim()
                : Path.Combine(home, ".config");

            string[] watchDirs =
            [
                Path.Combine(xdgConfig, "autostart"),
                "/etc/xdg/autostart",
                Path.Combine(xdgConfig, "systemd", "user"),
                "/etc/systemd/system",
                "/etc/cron.d",
                "/etc/udev/rules.d"
            ];

            foreach (string dir in watchDirs)
            {
                if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
                try
                {
                    var watcher = new FileSystemWatcher(dir)
                    {
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
                        EnableRaisingEvents = true
                    };
                    watcher.Created += (s, e) =>
                    {
                        _ = NotifyPersistenceAttempt("LINUX_PERSISTENCE_FILE", e.Name ?? "Unknown", e.FullPath, dir);
                    };
                    _watchers.Add(watcher);
                }
                catch { }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PersistenceMonitor] Linux watcher notice: {ex.Message}");
        }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void SnapshotRunKeys()
    {
        try
        {
            ReadSubkeyValues(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run");
            ReadSubkeyValues(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run");
            ReadSubkeyValues(Registry.LocalMachine, @"Software\Microsoft\Windows NT\CurrentVersion\Windows");
            ReadSubkeyValues(Registry.LocalMachine, @"Software\Microsoft\NetSh");
            ReadSubkeyValues(Registry.CurrentUser, @"Environment");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ReadSubkeyValues(RegistryKey root, string subKey)
    {
        try
        {
            using var key = root.OpenSubKey(subKey);
            if (key != null)
            {
                foreach (var valName in key.GetValueNames())
                {
                    var val = key.GetValue(valName)?.ToString() ?? string.Empty;
                    _knownRegistryEntries.Add($"{root.Name}\\{subKey}\\{valName}={val}");
                }
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void CheckRegistryMutations()
    {
        CheckSubkey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run");
        CheckSubkey(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run");
        CheckSubkey(Registry.LocalMachine, @"Software\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs");
        CheckSubkey(Registry.LocalMachine, @"Software\Microsoft\NetSh");
        CheckSubkey(Registry.CurrentUser, @"Environment", "UserInitMprLogonScript");
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void CheckSubkey(RegistryKey root, string subKey, string? onlyValueName = null)
    {
        try
        {
            using var key = root.OpenSubKey(subKey);
            if (key != null)
            {
                foreach (var valName in key.GetValueNames())
                {
                    if (!string.IsNullOrEmpty(onlyValueName) &&
                        !valName.Equals(onlyValueName, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var val = key.GetValue(valName)?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(val)) continue;
                    string entry = $"{root.Name}\\{subKey}\\{valName}={val}";
                    if (!_knownRegistryEntries.Contains(entry))
                    {
                        _knownRegistryEntries.Add(entry);
                        string eventTag = string.IsNullOrEmpty(onlyValueName) ? "REGISTRY_RUN_KEY" : "REGISTRY_DLL_HOOK";
                        _ = NotifyPersistenceAttempt(eventTag, valName, val, $"{root.Name}\\{subKey}");
                    }
                }
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void SetupStartupFolderWatchers()
    {
        try
        {
            string userStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            string commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);

            void WatchDir(string path)
            {
                if (Directory.Exists(path))
                {
                    var watcher = new FileSystemWatcher(path)
                    {
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
                        EnableRaisingEvents = true
                    };
                    watcher.Created += (s, e) =>
                    {
                        _ = NotifyPersistenceAttempt("STARTUP_FOLDER_FILE", e.Name ?? "Unknown", e.FullPath, path);
                    };
                    _watchers.Add(watcher);
                }
            }

            WatchDir(userStartup);
            WatchDir(commonStartup);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PersistenceMonitor] Watcher error: {ex.Message}");
        }
    }

    private async Task NotifyPersistenceAttempt(string type, string name, string value, string location)
    {
        // Invalidate persistence scan cache immediately so UI queries reflect fresh state
        SysGuard.Backend.Services.Native.Win32PersistenceApi.InvalidateCache();
        Console.WriteLine($"[PERSISTENCE DETECTED] Type: {type}, Name: {name}, Target: {value}");

        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "PERSISTENCE_ALERT",
            Timestamp = DateTime.UtcNow,
            Payload = new { type, name, value, location }
        });

        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
            db.SecurityEvents.Add(new SecurityEventRecord
            {
                EventType = "PERSISTENCE_ATTEMPT",
                Severity = "Warning",
                SourceModule = "PersistenceMonitor",
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { type, name, value, location }),
                Timestamp = DateTime.UtcNow
            });
            await db.SaveChangesAsync();
        }
        catch { }
    }
}

