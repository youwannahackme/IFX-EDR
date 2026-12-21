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

        foreach (var w in _watchers)
        {
            w.Dispose();
        }
    }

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

    private void CheckRegistryMutations()
    {
        CheckSubkey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run");
        CheckSubkey(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run");
        CheckSubkey(Registry.LocalMachine, @"Software\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs");
        CheckSubkey(Registry.LocalMachine, @"Software\Microsoft\NetSh");
        CheckSubkey(Registry.CurrentUser, @"Environment", "UserInitMprLogonScript");
    }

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

