using System.Diagnostics;
using System.Management;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Forensics;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Background;

public enum OperationalMode
{
    MonitorOnly,
    DetectAndAlert,
    ActiveDefense
}

public class ProcessMonitorService : BackgroundService
{
    public static OperationalMode CurrentMode { get; set; } = OperationalMode.DetectAndAlert;

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ScreenCaptureService _screenCapture;
    private readonly WebcamCaptureService _webcamCapture;
    private readonly AudioRecordingService _audioRecording;
    private readonly VaultStorageManager _vaultStorage;
    private readonly DiscordAlertDispatcher _discordDispatcher;
    private readonly TelemetryWebSocketHub _wsHub;
    private IDisposable? _startWatcher;
    private IDisposable? _stopWatcher;

    public ProcessMonitorService(
        IServiceScopeFactory scopeFactory,
        ScreenCaptureService screenCapture,
        WebcamCaptureService webcamCapture,
        AudioRecordingService audioRecording,
        VaultStorageManager vaultStorage,
        DiscordAlertDispatcher discordDispatcher,
        TelemetryWebSocketHub wsHub)
    {
        _scopeFactory = scopeFactory;
        _screenCapture = screenCapture;
        _webcamCapture = webcamCapture;
        _audioRecording = audioRecording;
        _vaultStorage = vaultStorage;
        _discordDispatcher = discordDispatcher;
        _wsHub = wsHub;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Console.WriteLine(OperatingSystem.IsLinux()
            ? "[ProcessMonitor] Initializing Linux /proc process telemetry monitor..."
            : "[ProcessMonitor] Initializing Win32 process creation event watchers...");

        try
        {
            using var initScope = _scopeFactory.CreateScope();
            var initDb = initScope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
            var modeSetting = await initDb.Settings.FirstOrDefaultAsync(s => s.Key == "OperationalMode", stoppingToken);
            if (modeSetting != null)
            {
                CurrentMode = modeSetting.Value.ToUpperInvariant() switch
                {
                    "MONITOR_ONLY" => OperationalMode.MonitorOnly,
                    "ACTIVE_DEFENSE" => OperationalMode.ActiveDefense,
                    _ => OperationalMode.DetectAndAlert
                };
            }
            Console.WriteLine($"[ProcessMonitor] Active Operational Mode: {CurrentMode} (Default: DetectAndAlert)");
        }
        catch { }

        bool usePollingFallback = true;
        var seenPids = new Dictionary<int, string>();

        if (OperatingSystem.IsWindows())
        {
            usePollingFallback = !TryStartWindowsWmiWatchers();
        }

        if (usePollingFallback)
        {
            if (OperatingSystem.IsLinux())
            {
                Console.WriteLine("[ProcessMonitor] Linux /proc high-frequency polling monitor active (350ms).");
            }

            foreach (var p in Process.GetProcesses())
            {
                try { seenPids[p.Id] = p.ProcessName; }
                catch { }
                finally { p.Dispose(); }
            }
        }

        // Keep service alive and perform active polling sweep when running un-elevated or on Linux
        while (!stoppingToken.IsCancellationRequested)
        {
            if (usePollingFallback)
            {
                try
                {
                    var currentProcs = Process.GetProcesses();
                    var currentIds = new HashSet<int>();
                    var newOnes = new List<(int Pid, string Name)>();

                    foreach (var p in currentProcs)
                    {
                        try
                        {
                            int id = p.Id;
                            string name = p.ProcessName;
                            currentIds.Add(id);
                            if (!seenPids.ContainsKey(id))
                            {
                                seenPids[id] = name;
                                newOnes.Add((id, name));
                            }
                        }
                        catch { }
                        finally { p.Dispose(); }
                    }

                    // Broadcast PROCESS_EXIT for departed processes
                    var exited = seenPids.Where(kv => !currentIds.Contains(kv.Key)).ToList();
                    foreach (var exProc in exited)
                    {
                        seenPids.Remove(exProc.Key);
                        _ = _wsHub.BroadcastAsync(new TelemetryMessage
                        {
                            Type = "PROCESS_EXIT",
                            Timestamp = DateTime.UtcNow,
                            Payload = new { processName = exProc.Value, pid = exProc.Key }
                        });
                    }

                    if (newOnes.Count > 0)
                    {
                        var parentMap = Win32ProcessApi.GetProcessParentMap();
                        foreach (var np in newOnes)
                        {
                            parentMap.TryGetValue(np.Pid, out int ppid);
                            string cmdLine = Win32ProcessApi.GetProcessCommandLine(np.Pid);
                            _ = HandleProcessStartAsync(np.Name, np.Pid, ppid, cmdLine);
                        }
                    }
                }
                catch { }

                await Task.Delay(350, stoppingToken);
            }
            else
            {
                await Task.Delay(5000, stoppingToken);
            }
        }

        if (OperatingSystem.IsWindows())
        {
            StopWindowsWmiWatchers();
        }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private bool TryStartWindowsWmiWatchers()
    {
        try
        {
            // Monitor process start events via WMI
            var startQuery = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");
            var startWatcher = new ManagementEventWatcher(startQuery);
            startWatcher.EventArrived += (s, e) =>
            {
                try
                {
                    string processName = e.NewEvent.Properties["ProcessName"]?.Value?.ToString() ?? "Unknown";
                    int pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"]?.Value ?? 0);
                    int parentPid = Convert.ToInt32(e.NewEvent.Properties["ParentProcessID"]?.Value ?? 0);

                    // Grab command line synchronously while the process handle is still fresh
                    string commandLine = Win32ProcessApi.GetProcessCommandLine(pid);

                    _ = HandleProcessStartAsync(processName, pid, parentPid, commandLine);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[ProcessMonitor] Event error: {ex.Message}");
                }
            };
            startWatcher.Start();
            _startWatcher = startWatcher;

            // Monitor process stop events via WMI
            var stopQuery = new WqlEventQuery("SELECT * FROM Win32_ProcessStopTrace");
            var stopWatcher = new ManagementEventWatcher(stopQuery);
            stopWatcher.EventArrived += (s, e) =>
            {
                try
                {
                    string processName = e.NewEvent.Properties["ProcessName"]?.Value?.ToString() ?? "Unknown";
                    int pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"]?.Value ?? 0);

                    _ = _wsHub.BroadcastAsync(new TelemetryMessage
                    {
                        Type = "PROCESS_EXIT",
                        Timestamp = DateTime.UtcNow,
                        Payload = new { processName, pid }
                    });
                }
                catch { }
            };
            stopWatcher.Start();
            _stopWatcher = stopWatcher;

            Console.WriteLine("[ProcessMonitor] Real-time WMI Process watchers active.");
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[ProcessMonitor] WMI Hook warning: {ex.Message}. Running high-frequency polling fallback (350ms).");
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void StopWindowsWmiWatchers()
    {
        try
        {
            (_startWatcher as ManagementEventWatcher)?.Stop();
            _startWatcher?.Dispose();
            (_stopWatcher as ManagementEventWatcher)?.Stop();
            _stopWatcher?.Dispose();
        }
        catch { }
    }

    public async Task HandleProcessStartAsync(string processName, int pid, int parentPid, string commandLine = "")
    {
        if (PlatformPaths.IsSystemOrKernelPid(pid) || pid == Environment.ProcessId) return;

        // If command line wasn't retrieved on arrival, try once more before querying path
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            commandLine = Win32ProcessApi.GetProcessCommandLine(pid);
        }

        // Query execution details
        string exePath = Win32ProcessApi.GetProcessExecutablePath(pid);
        DateTime? creationTime = Win32ProcessApi.GetProcessCreationTimeUtc(pid);
        string sha256 = Win32ProcessApi.GetFileSha256(exePath);
        bool isElevated = Win32ProcessApi.IsProcessElevated(pid, out string elevationType);

        // Check if Parent Process Name can be resolved
        string parentName = "System";
        try
        {
            if (parentPid > 4)
            {
                using var parentProc = Process.GetProcessById(parentPid);
                parentName = parentProc.ProcessName;
            }
        }
        catch
        {
            parentName = $"PID {parentPid}";
        }

        // Skip SysGuard's own diagnostic subprocesses (e.g. schtasks query)
        if (parentPid == Environment.ProcessId)
        {
            return;
        }

        // 1. Living-off-the-Land (LOLBin) Command-Line Abuse Detection (catches obfuscated PS, mshta, certutil, rundll32, bitsadmin)
        var cmdFinding = LolBinInspector.Inspect(processName, exePath, commandLine, parentName);
        if (cmdFinding != null)
        {
            var enforcement = Win32ProcessApi.ExecuteModeAwareEnforcement(
                CurrentMode,
                allowTerminateInActiveDefense: cmdFinding.ShouldTerminate,
                pid,
                processName,
                exePath,
                creationTime);

            if (!enforcement.ValidationPassed)
            {
                Console.WriteLine($"[LOLBIN SHIELD] Suppressing enforcement on PID {pid}: {enforcement.Reason}");
                return;
            }

            string actionTaken = enforcement.ActionTaken;

            Console.WriteLine($"[LOLBIN SHIELD] {cmdFinding.RuleId} [{actionTaken}] {processName} (PID: {pid}) | Mode: {CurrentMode} | Conf: {cmdFinding.Confidence}");

            await _wsHub.BroadcastAsync(new TelemetryMessage
            {
                Type = "THREAT_NEUTRALIZED",
                Timestamp = DateTime.UtcNow,
                Payload = new
                {
                    pid,
                    processName,
                    parentName,
                    parentPid,
                    ruleId = cmdFinding.RuleId,
                    technique = cmdFinding.Technique,
                    commandLine,
                    confidence = cmdFinding.Confidence,
                    decodedPayload = cmdFinding.DecodedPayload,
                    action = actionTaken,
                    operationalMode = CurrentMode.ToString(),
                    reason = $"{cmdFinding.Summary} [{cmdFinding.Technique}]",
                    timestamp = DateTime.UtcNow
                }
            });

            try
            {
                using var evtScope = _scopeFactory.CreateScope();
                var evtDb = evtScope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
                evtDb.SecurityEvents.Add(new SecurityEventRecord
                {
                    EventType = "LOLBIN_BLOCKED",
                    Severity = cmdFinding.Severity,
                    SourceModule = "ProcessMonitorService",
                    DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                    {
                        pid,
                        processName,
                        parentName,
                        exePath,
                        commandLine,
                        cmdFinding.RuleId,
                        cmdFinding.Technique,
                        cmdFinding.Confidence,
                        cmdFinding.Summary,
                        cmdFinding.DecodedPayload,
                        operationalMode = CurrentMode.ToString(),
                        action = actionTaken
                    }),
                    Timestamp = DateTime.UtcNow
                });
                await evtDb.SaveChangesAsync();
            }
            catch { }

            return;
        }

        // 2. Living-off-the-Land (LoLBin) Malicious Parent-Child Anomaly Defense
        string lowerParent = parentName.ToLowerInvariant();
        string lowerProc = processName.ToLowerInvariant();

        bool isDangerousParent = lowerParent.Contains("winword") || lowerParent.Contains("excel") || 
                                 lowerParent.Contains("powerpnt") || lowerParent.Contains("outlook") || 
                                 lowerParent.Contains("acrord32") || lowerParent.Contains("chrome") || 
                                 lowerParent.Contains("msedge") || lowerParent.Contains("brave") ||
                                 lowerParent.Contains("soffice") || lowerParent.Contains("libreoffice") ||
                                 lowerParent.Contains("firefox") || lowerParent.Contains("chromium");

        bool isAbusedChild = lowerProc.Contains("powershell") || lowerProc.Contains("cmd") || 
                             lowerProc.Contains("wscript") || lowerProc.Contains("cscript") || 
                             lowerProc.Contains("mshta") || lowerProc.Contains("certutil") || 
                             lowerProc.Contains("bitsadmin") || lowerProc.Contains("vssadmin") ||
                             lowerProc.Contains("rundll32") || lowerProc.Contains("regsvr32") ||
                             (OperatingSystem.IsLinux() && (lowerProc is "sh" or "bash" or "dash" or "nc" or "ncat" or "socat"));

        if (isDangerousParent && isAbusedChild)
        {
            var enforcement = Win32ProcessApi.ExecuteModeAwareEnforcement(
                CurrentMode,
                allowTerminateInActiveDefense: true,
                pid,
                processName,
                exePath,
                creationTime);

            if (!enforcement.ValidationPassed)
            {
                Console.WriteLine($"[SHIELD ACTIVATED] Suppressing anomaly enforcement on PID {pid}: {enforcement.Reason}");
                return;
            }

            string actionTaken = enforcement.ActionTaken;

            Console.WriteLine($"[SHIELD ACTIVATED] Malicious Child [{actionTaken}]: {processName} (PID: {pid}) spawned by {parentName}! Mode: {CurrentMode}");

            await _wsHub.BroadcastAsync(new TelemetryMessage
            {
                Type = "THREAT_NEUTRALIZED",
                Timestamp = DateTime.UtcNow,
                Payload = new
                {
                    pid,
                    processName,
                    parentName,
                    parentPid,
                    commandLine,
                    action = actionTaken,
                    operationalMode = CurrentMode.ToString(),
                    reason = $"Living-off-the-Land exploit blocked: {parentName} attempted to spawn {processName} command shell",
                    timestamp = DateTime.UtcNow
                }
            });

            return; // Neutralized!
        }

        // Broadcast general process start event to UI
        await _wsHub.BroadcastAsync(new TelemetryMessage
        {
            Type = "PROCESS_START",
            Timestamp = DateTime.UtcNow,
            Payload = new
            {
                processName,
                pid,
                parentPid,
                parentName,
                exePath,
                commandLine,
                sha256,
                isElevated,
                elevationType
            }
        });

        // If NOT elevated, normal execution flow ends here
        if (!isElevated) return;

        // Elevated execution detected!
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();

        // Check whitelist
        if (!string.IsNullOrEmpty(sha256))
        {
            bool isWhitelisted = await db.WhitelistedHashes.AnyAsync(w => w.Sha256Hash == sha256);
            if (isWhitelisted)
            {
                Console.WriteLine($"[ProcessMonitor] Process '{processName}' (SHA-256: {sha256}) is whitelisted. Suppressing Admin alert.");
                return;
            }
        }

        // Ignore standard OS system/PPL daemons (Windows and Linux)
        string cleanProcName = Path.GetFileNameWithoutExtension(lowerProc);
        string lowerPath = exePath.ToLowerInvariant();
        if (cleanProcName is "svchost" or "sihost" or "taskhostw" or "csrss" or "lsass" or "services" or
            "smss" or "wininit" or "dwm" or "fontdrvhost" or "registry" or "audiodg" or "conhost" or
            "dllhost" or "runtimebroker" or "backgroundtaskhost" or "searchindexer" or "wudfhost" or
            "securityhealthservice" or "msmpeng" or "mpdefendercoreservice" or "nissrv" ||
            lowerPath.Contains(@"c:\windows\system32\svchost.exe") ||
            lowerPath.Contains(@"c:\windows\system32\sihost.exe") ||
            lowerPath.Contains(@"c:\windows\system32\taskhostw.exe") ||
            elevationType is "Protected (PPL)" or "Protected (Restricted)" ||
            (OperatingSystem.IsLinux() && Win32TrustedBaseline.IsCriticalLinuxProcess(cleanProcName, exePath)))
        {
            return;
        }

        Console.WriteLine($"[ALERT] ELEVATED ADMIN EXECUTION DETECTED: {processName} (PID: {pid})");

        // 1. Create Dedicated Incident Vault Folder with strict NTFS ACL
        string incidentId = Guid.NewGuid().ToString();
        var paths = _vaultStorage.CreateIncidentVault(processName, pid);

        // 2. Parallel Stage A — Strict Opt-In Privacy-Aware Encrypted Visual Capture (ALL sensors default OFF)
        bool enableCam = false;
        bool enableScreen = false;
        bool enableDiscord = false;
        try
        {
            var camSetting = await db.Settings.FirstOrDefaultAsync(s => s.Key == "EnableWebcamCapture");
            enableCam = bool.TryParse(camSetting?.Value, out bool ec) && ec;
            var screenSetting = await db.Settings.FirstOrDefaultAsync(s => s.Key == "EnableScreenCapture");
            enableScreen = bool.TryParse(screenSetting?.Value, out bool es) && es;
            var discordSetting = await db.Settings.FirstOrDefaultAsync(s => s.Key == "EnableDiscordAlerts");
            enableDiscord = bool.TryParse(discordSetting?.Value, out bool ed) && ed;
        }
        catch { }

        string? snapHash = null;
        string? camHash = null;
        bool snapCaptured = false;
        bool camCaptured = false;

        if (enableScreen || enableCam)
        {
            string activeSensorLabel = (enableScreen && enableCam) ? "SCREEN + WEBCAM" : (enableScreen ? "SCREEN" : "WEBCAM");
            await _wsHub.BroadcastAsync(new TelemetryMessage
            {
                Type = "CAPTURE_STATUS",
                Timestamp = DateTime.UtcNow,
                Payload = new
                {
                    active = true,
                    sensor = activeSensorLabel,
                    incidentId,
                    purpose = ScreenCaptureService.DocumentedPurpose
                }
            });

            try
            {
                await Task.Run(() =>
                {
                    if (enableScreen)
                    {
                        (snapCaptured, snapHash) = _screenCapture.CaptureScreenEncrypted(paths.SnapshotPngPath, incidentId, consentGranted: true);
                    }
                    if (enableCam)
                    {
                        (camCaptured, camHash) = _webcamCapture.CaptureFrameEncrypted(paths.WebcamJpgPath, incidentId, consentGranted: true);
                    }
                });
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
                        sensor = activeSensorLabel,
                        incidentId,
                        purpose = ScreenCaptureService.DocumentedPurpose
                    }
                });
            }
        }

        // Fetch Discord Webhook URL & Audio Duration from Settings
        var webhookSetting = await db.Settings.FirstOrDefaultAsync(s => s.Key == "DiscordWebhookUrl");
        string webhookUrl = webhookSetting?.Value ?? string.Empty;

        var durationSetting = await db.Settings.FirstOrDefaultAsync(s => s.Key == "AudioDurationSeconds");
        int audioDurationSeconds = 30;
        if (durationSetting != null && int.TryParse(durationSetting.Value, out int d))
        {
            audioDurationSeconds = d;
        }

        // 3. Dispatch to Discord Webhook ONLY when explicitly opted in (EnableDiscordAlerts == true)
        string recordedCmdLine = string.IsNullOrWhiteSpace(commandLine) ? exePath : commandLine;
        var meta = new DiscordAlertDispatcher.AlertMetadata
        {
            IncidentId = incidentId,
            ProcessName = processName,
            Pid = pid,
            ParentProcessName = parentName,
            ParentPid = parentPid,
            CommandLine = recordedCmdLine,
            Sha256Hash = sha256,
            Timestamp = DateTime.UtcNow,
            LocalAudioPath = paths.AmbientAudioWavPath
        };

        var (discordSuccess, discordError) = await _discordDispatcher.SendAdminAlertAsync(
            webhookUrl,
            meta,
            snapCaptured ? paths.SnapshotPngPath : string.Empty,
            camCaptured ? paths.WebcamJpgPath : string.Empty,
            enableDiscordAlerts: enableDiscord);

        // 4. Save Incident atomically through serialized SignAndAnchorIncidentAsync with encrypted metadata & bound media hashes
        var manifest = new { snapshotHash = snapHash, webcamHash = camHash, recordedAt = DateTime.UtcNow };

        var incident = new IncidentRecord
        {
            Id = incidentId,
            ProcessName = processName,
            Pid = pid,
            ParentPid = parentPid,
            ParentProcessName = parentName,
            ExecutablePath = exePath,
            CommandLine = recordedCmdLine,
            Sha256Hash = sha256,
            ElevationType = elevationType,
            Timestamp = DateTime.UtcNow,
            VaultDirectory = paths.DirectoryPath,
            ScreenSnapshotPath = snapCaptured ? paths.SnapshotPngPath : string.Empty,
            WebcamImagePath = camCaptured ? paths.WebcamJpgPath : string.Empty,
            AudioFilePath = paths.AmbientAudioWavPath,
            AudioStatus = "Recording",
            AudioDurationSeconds = audioDurationSeconds,
            DiscordDeliveryStatus = !enableDiscord ? "Disabled (Opt-In Required)" : (string.IsNullOrWhiteSpace(webhookUrl) ? "Skipped (No URL)" : (discordSuccess ? "Delivered" : "Failed")),
            DiscordErrorMessage = discordError,
            EvidenceManifestJson = System.Text.Json.JsonSerializer.Serialize(manifest),
            CapturePurpose = ScreenCaptureService.DocumentedPurpose
        };

        await SysGuard.Backend.Controllers.VaultController.SignAndAnchorIncidentAsync(
            db,
            incident,
            encryptMetadata: true);

        // 5. Broadcast ADMIN_ALERT event to React UI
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

        // 6. Parallel Stage B — Opt-In Local Encrypted Ambient Audio Recording
        _audioRecording.StartBackgroundRecording(incident.Id, paths.AmbientAudioWavPath, audioDurationSeconds);
    }
}

