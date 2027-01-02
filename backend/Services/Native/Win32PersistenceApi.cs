using System.Diagnostics;
using System.Management;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static class Win32PersistenceApi
{
    public class PersistenceItem
    {
        public string Id { get; set; } = string.Empty;
        public string Category { get; set; } = string.Empty; // "Registry", "StartupFolder", "ScheduledTask", "WmiConsumer", "DllExtension"
        public string Name { get; set; } = string.Empty;
        public string Location { get; set; } = string.Empty;
        public string Command { get; set; } = string.Empty;
        public string TargetPath { get; set; } = string.Empty;
        public bool FileExists { get; set; }
        public string Sha256 { get; set; } = string.Empty;
        public string Signer { get; set; } = string.Empty;
        public string SignatureStatus { get; set; } = string.Empty; // "Verified_Microsoft", "Verified_ThirdParty", "Unsigned", "File_Missing", "Tampered", "Untrusted_Root"
        public bool IsEnabled { get; set; } = true;

        // Extended DLL / Hosted Payload Verification
        public string TargetType { get; set; } = "Executable"; // "Executable", "DLL", "HostedDLL", "KernelDriver", "Script", "LOLBin+Payload"
        public string ReferencedDllPath { get; set; } = string.Empty;
        public bool DllExists { get; set; }
        public string DllSha256 { get; set; } = string.Empty;
        public string DllSigner { get; set; } = string.Empty;
        public string DllSignatureStatus { get; set; } = string.Empty;
        public string VerificationNotes { get; set; } = string.Empty;
    }

    private static readonly object _cacheLock = new();
    private static readonly object _scanLock = new();
    private static List<PersistenceItem>? _cachedNonSystem;
    private static DateTime _lastCacheTimeNonSystem = DateTime.MinValue;
    private static List<PersistenceItem>? _cachedAll;
    private static DateTime _lastCacheTimeAll = DateTime.MinValue;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(60);

    public static void InvalidateCache()
    {
        lock (_cacheLock)
        {
            _cachedNonSystem = null;
            _cachedAll = null;
            _lastCacheTimeNonSystem = DateTime.MinValue;
            _lastCacheTimeAll = DateTime.MinValue;
        }
    }

    public record PersistenceScanMetadata(DateTime ScannedAtUtc, bool FromCache);

    public static PersistenceScanMetadata LastScanMetadata { get; private set; } = new(DateTime.MinValue, false);

    public static List<PersistenceItem> GetAllPersistenceItems(bool includeAllWindowsTasks = false, bool forceRefresh = false)
    {
        lock (_cacheLock)
        {
            if (!forceRefresh)
            {
                if (!includeAllWindowsTasks && _cachedNonSystem != null && (DateTime.UtcNow - _lastCacheTimeNonSystem) < CacheTtl)
                {
                    LastScanMetadata = new PersistenceScanMetadata(_lastCacheTimeNonSystem, true);
                    return new List<PersistenceItem>(_cachedNonSystem);
                }
                if (includeAllWindowsTasks && _cachedAll != null && (DateTime.UtcNow - _lastCacheTimeAll) < CacheTtl)
                {
                    LastScanMetadata = new PersistenceScanMetadata(_lastCacheTimeAll, true);
                    return new List<PersistenceItem>(_cachedAll);
                }
            }
        }

        // Prevent thundering-herd duplicate scans (e.g., startup warmup + concurrent HTTP request)
        lock (_scanLock)
        {
            lock (_cacheLock)
            {
                if (!forceRefresh)
                {
                    if (!includeAllWindowsTasks && _cachedNonSystem != null && (DateTime.UtcNow - _lastCacheTimeNonSystem) < CacheTtl)
                    {
                        LastScanMetadata = new PersistenceScanMetadata(_lastCacheTimeNonSystem, true);
                        return new List<PersistenceItem>(_cachedNonSystem);
                    }
                    if (includeAllWindowsTasks && _cachedAll != null && (DateTime.UtcNow - _lastCacheTimeAll) < CacheTtl)
                    {
                        LastScanMetadata = new PersistenceScanMetadata(_lastCacheTimeAll, true);
                        return new List<PersistenceItem>(_cachedAll);
                    }
                }
            }

            var items = new List<PersistenceItem>();

            if (OperatingSystem.IsLinux())
            {
                items.AddRange(LinuxPersistenceApi.GetAllPersistenceItems(includeAllWindowsTasks));
            }
            else if (OperatingSystem.IsWindows())
            {
                items.AddRange(GetAllWindowsPersistenceItems(includeAllWindowsTasks));
            }

            DateTime completedUtc = DateTime.UtcNow;
            lock (_cacheLock)
            {
                if (!includeAllWindowsTasks)
                {
                    _cachedNonSystem = new List<PersistenceItem>(items);
                    _lastCacheTimeNonSystem = completedUtc;
                }
                else
                {
                    _cachedAll = new List<PersistenceItem>(items);
                    _lastCacheTimeAll = completedUtc;
                }
                LastScanMetadata = new PersistenceScanMetadata(completedUtc, false);
            }

            return items;
        }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static List<PersistenceItem> GetAllWindowsPersistenceItems(bool includeAllWindowsTasks)
    {
        var items = new List<PersistenceItem>();
        items.AddRange(GetRegistryEntries());
        items.AddRange(GetStartupFolderEntries());
        items.AddRange(GetScheduledTaskEntries(includeAllWindowsTasks));
        items.AddRange(GetWmiConsumers());
        items.AddRange(GetDllAndServicePersistenceEntries(includeAllWindowsTasks));
        return items;
    }

    [SupportedOSPlatform("windows")]
    private static List<PersistenceItem> GetRegistryEntries()
    {
        var list = new List<PersistenceItem>();

        var registryLocations = new (RegistryKey Root, string KeyPath, string HiveName)[]
        {
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKCU"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM"),
            (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
            (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "HKLM")
        };

        foreach (var loc in registryLocations)
        {
            try
            {
                using var key = loc.Root.OpenSubKey(loc.KeyPath);
                if (key == null) continue;

                foreach (var valName in key.GetValueNames())
                {
                    // For Winlogon, only check Userinit and Shell
                    if (loc.KeyPath.EndsWith("Winlogon", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!valName.Equals("Userinit", StringComparison.OrdinalIgnoreCase) &&
                            !valName.Equals("Shell", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }

                    var rawVal = key.GetValue(valName)?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(rawVal)) continue;

                    // Winlogon\Userinit and Shell support comma-separated chained binaries (classic persistence hijack)
                    bool isCommaChained = loc.KeyPath.EndsWith("Winlogon", StringComparison.OrdinalIgnoreCase) &&
                                          (valName.Equals("Userinit", StringComparison.OrdinalIgnoreCase) ||
                                           valName.Equals("Shell", StringComparison.OrdinalIgnoreCase));

                    var commandEntries = isCommaChained
                        ? rawVal.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        : new[] { rawVal };

                    int entryIdx = 0;
                    foreach (var entryCmd in commandEntries)
                    {
                        if (string.IsNullOrWhiteSpace(entryCmd)) continue;
                        string targetPath = Win32SignatureApi.ExtractExecutablePath(entryCmd);
                        string displayName = entryIdx == 0 ? valName : $"{valName} [Chained #{entryIdx + 1}]";
                        list.Add(BuildVerifiedItem(
                            id: $"REG_{StableHashHex($"{loc.HiveName}\\{loc.KeyPath}\\{valName}#{entryIdx}")}",
                            category: "Registry",
                            name: displayName,
                            location: $"{loc.HiveName}\\{loc.KeyPath}",
                            command: entryCmd,
                            targetPath: targetPath,
                            extraNote: entryIdx > 0 ? "WARNING: Secondary chained binary appended to Winlogon entry!" : null));
                        entryIdx++;
                    }
                }
            }
            catch { }
        }

        return list;
    }

    [SupportedOSPlatform("windows")]
    private static List<PersistenceItem> GetStartupFolderEntries()
    {
        var list = new List<PersistenceItem>();

        var startupDirs = new (string Path, string Scope)[]
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.Startup), "User Startup"),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "All Users Startup")
        };

        foreach (var dir in startupDirs)
        {
            if (!Directory.Exists(dir.Path)) continue;

            try
            {
                foreach (var file in Directory.GetFiles(dir.Path))
                {
                    string fileName = Path.GetFileName(file);
                    if (fileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;

                    string targetPath = file;
                    string commandLine = file;
                    if (file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        var (resolvedTarget, args) = ResolveShortcutDetails(file);
                        targetPath = resolvedTarget;
                        commandLine = string.IsNullOrWhiteSpace(args)
                            ? targetPath
                            : $"\"{targetPath}\" {args}";
                    }

                    list.Add(BuildVerifiedItem(
                        id: $"STARTUP_{StableHashHex(file)}",
                        category: "StartupFolder",
                        name: fileName,
                        location: dir.Scope,
                        command: commandLine,
                        targetPath: targetPath));
                }
            }
            catch { }
        }

        return list;
    }

    [SupportedOSPlatform("windows")]
    private static List<PersistenceItem> GetScheduledTaskEntries(bool includeAllWindowsTasks)
    {
        // Primary fast path: Native Windows Task Scheduler COM API (Schedule.Service)
        // Enumerates ExecAction and ComHandlerAction in ~50-150ms without CSV parsing or timeout drops.
        if (TryEnumerateScheduledTasksViaCom(includeAllWindowsTasks, out var comTasks))
        {
            return comTasks;
        }

        // Fallback path: schtasks.exe with generous 15s timeout and deduplication
        var list = new List<PersistenceItem>();
        var seenTaskPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            string schtasksPath = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
            var psi = new ProcessStartInfo
            {
                FileName = schtasksPath,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("/query");
            psi.ArgumentList.Add("/fo");
            psi.ArgumentList.Add("csv");
            psi.ArgumentList.Add("/v");

            using var proc = Process.Start(psi);
            if (proc == null) return list;

            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(15000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return list;
            }
            string output = stdoutTask.GetAwaiter().GetResult();
            _ = stderrTask.GetAwaiter().GetResult();

            using var reader = new StringReader(output);
            string? headerLine = reader.ReadLine();
            if (headerLine == null) return list;

            var headers = ParseCsvLine(headerLine);
            int taskNameIdx = headers.IndexOf("TaskName");
            int taskToRunIdx = headers.IndexOf("Task To Run");
            int authorIdx = headers.IndexOf("Author");
            int statusIdx = headers.IndexOf("Scheduled Task State");

            if (taskNameIdx < 0 || taskToRunIdx < 0)
            {
                if (headers.Count >= 12)
                {
                    taskNameIdx = 1;
                    authorIdx = 7;
                    taskToRunIdx = 8;
                    statusIdx = 11;
                }
                else
                {
                    return list;
                }
            }

            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var cols = ParseCsvLine(line);
                if (cols.Count <= Math.Max(taskNameIdx, taskToRunIdx)) continue;

                string taskName = cols[taskNameIdx].Trim('\"').Trim();
                if (taskName.Equals("TaskName", StringComparison.OrdinalIgnoreCase) ||
                    taskName.Contains("TaskName", StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(taskName))
                {
                    continue;
                }

                string taskToRun = cols[taskToRunIdx].Trim('\"').Trim();
                if (taskToRun.Equals("Task To Run", StringComparison.OrdinalIgnoreCase) ||
                    taskToRun.Contains("Task To Run", StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(taskToRun) ||
                    taskToRun.Equals("N/A", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!includeAllWindowsTasks &&
                    taskName.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!seenTaskPaths.Add($"{taskName}|{taskToRun}")) continue;

                string author = authorIdx >= 0 && cols.Count > authorIdx ? cols[authorIdx].Trim('\"') : string.Empty;
                string state = statusIdx >= 0 && cols.Count > statusIdx ? cols[statusIdx].Trim('\"') : "Enabled";

                string targetPath = ResolveNativeOrSystemPath(taskToRun);
                list.Add(BuildVerifiedItem(
                    id: $"TASK_{StableHashHex(taskName)}",
                    category: "ScheduledTask",
                    name: Path.GetFileName(taskName),
                    location: taskName,
                    command: taskToRun,
                    targetPath: targetPath,
                    fallbackSigner: author,
                    isEnabled: !state.Equals("Disabled", StringComparison.OrdinalIgnoreCase)));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Win32PersistenceApi] Task query error: {ex.Message}");
        }

        return list;
    }

    [SupportedOSPlatform("windows")]
    private static bool TryEnumerateScheduledTasksViaCom(bool includeAllWindowsTasks, out List<PersistenceItem> list)
    {
        list = new List<PersistenceItem>();
        object? serviceObj = null;
        try
        {
            Type? schedType = Type.GetTypeFromProgID("Schedule.Service");
            if (schedType == null) return false;

            serviceObj = Activator.CreateInstance(schedType);
            if (serviceObj == null) return false;

            dynamic service = serviceObj;
            service.Connect();

            dynamic rootFolder = service.GetFolder("\\");
            EnumerateComTaskFolder(rootFolder, includeAllWindowsTasks, list);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Win32PersistenceApi] Schedule.Service COM notice: {ex.Message}");
            list.Clear();
            return false;
        }
        finally
        {
            if (serviceObj != null && System.Runtime.InteropServices.Marshal.IsComObject(serviceObj))
            {
                try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(serviceObj); } catch { }
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void EnumerateComTaskFolder(dynamic folder, bool includeAllWindowsTasks, List<PersistenceItem> list)
    {
        try
        {
            string folderPath = folder.Path?.ToString() ?? "\\";
            if (!includeAllWindowsTasks &&
                folderPath.StartsWith(@"\Microsoft\Windows", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            dynamic tasks = folder.GetTasks(1); // TASK_ENUM_HIDDEN = 1 (also catches hidden malicious tasks!)
            int taskCount = (int)tasks.Count;
            for (int i = 1; i <= taskCount; i++)
            {
                object? taskObj = null;
                try
                {
                    taskObj = tasks[i];
                    dynamic task = taskObj;
                    string taskPath = task.Path?.ToString() ?? string.Empty;
                    string taskName = task.Name?.ToString() ?? Path.GetFileName(taskPath);
                    bool isEnabled = true;
                    try { isEnabled = (bool)task.Enabled; } catch { }

                    if (string.IsNullOrWhiteSpace(taskPath)) continue;
                    if (!includeAllWindowsTasks &&
                        taskPath.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    dynamic def = task.Definition;
                    string author = string.Empty;
                    try { author = def.RegistrationInfo?.Author?.ToString() ?? string.Empty; } catch { }

                    dynamic actions = def.Actions;
                    int actionCount = (int)actions.Count;
                    for (int a = 1; a <= actionCount; a++)
                    {
                        try
                        {
                            dynamic action = actions[a];
                            int actionType = (int)action.Type;

                            if (actionType == 0) // TASK_ACTION_EXEC
                            {
                                string rawExec = action.Path?.ToString() ?? string.Empty;
                                string rawArgs = action.Arguments?.ToString() ?? string.Empty;
                                if (string.IsNullOrWhiteSpace(rawExec)) continue;

                                string fullCommand = string.IsNullOrWhiteSpace(rawArgs)
                                    ? rawExec
                                    : $"{rawExec} {rawArgs}";
                                string targetPath = ResolveNativeOrSystemPath(rawExec);
                                string displayName = actionCount > 1 ? $"{taskName} [Action #{a}]" : taskName;

                                list.Add(BuildVerifiedItem(
                                    id: $"TASK_{StableHashHex($"{taskPath}#{a}")}",
                                    category: "ScheduledTask",
                                    name: displayName,
                                    location: taskPath,
                                    command: fullCommand,
                                    targetPath: targetPath,
                                    fallbackSigner: author,
                                    isEnabled: isEnabled));
                            }
                            else if (actionType == 5) // TASK_ACTION_COM_HANDLER
                            {
                                string classId = action.ClassId?.ToString() ?? string.Empty;
                                if (string.IsNullOrWhiteSpace(classId)) continue;
                                string comTarget = ResolveComClsidPath(classId);
                                if (string.IsNullOrWhiteSpace(comTarget)) continue;

                                string displayName = actionCount > 1 ? $"{taskName} [COM #{a}]" : $"{taskName} [COM]";
                                list.Add(BuildVerifiedItem(
                                    id: $"TASK_COM_{StableHashHex($"{taskPath}#{a}")}",
                                    category: "ScheduledTask",
                                    name: displayName,
                                    location: taskPath,
                                    command: $"COM Handler {classId} -> {comTarget}",
                                    targetPath: comTarget,
                                    fallbackSigner: author,
                                    isEnabled: isEnabled,
                                    explicitTargetType: comTarget.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ? "DLL" : "Executable",
                                    extraNote: $"Scheduled Task COM Handler ({classId})"));
                            }
                        }
                        catch { }
                    }
                }
                catch { }
                finally
                {
                    if (taskObj != null && System.Runtime.InteropServices.Marshal.IsComObject(taskObj))
                    {
                        try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(taskObj); } catch { }
                    }
                }
            }

            dynamic subFolders = folder.GetFolders(0);
            int subCount = (int)subFolders.Count;
            for (int f = 1; f <= subCount; f++)
            {
                object? subObj = null;
                try
                {
                    subObj = subFolders[f];
                    EnumerateComTaskFolder(subObj, includeAllWindowsTasks, list);
                }
                catch { }
                finally
                {
                    if (subObj != null && System.Runtime.InteropServices.Marshal.IsComObject(subObj))
                    {
                        try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(subObj); } catch { }
                    }
                }
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static string ResolveComClsidPath(string clsid)
    {
        foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            foreach (var sub in new[] { $@"Software\Classes\CLSID\{clsid}\InprocServer32", $@"Software\Classes\CLSID\{clsid}\LocalServer32" })
            {
                try
                {
                    using var key = root.OpenSubKey(sub);
                    string raw = key?.GetValue(null)?.ToString() ?? string.Empty;
                    if (!string.IsNullOrWhiteSpace(raw))
                    {
                        return ResolveNativeOrSystemPath(raw);
                    }
                }
                catch { }
            }
        }
        return string.Empty;
    }

    private static string StableHashHex(string input)
    {
        byte[] bytes = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(input.ToLowerInvariant()));
        return Convert.ToHexString(bytes)[..12].ToLowerInvariant();
    }

    [SupportedOSPlatform("windows")]
    private static List<PersistenceItem> GetWmiConsumers()
    {
        var list = new List<PersistenceItem>();

        // 1. CommandLineEventConsumer
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM CommandLineEventConsumer");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    try
                    {
                        string name = obj["Name"]?.ToString() ?? "UnknownConsumer";
                        string cmd = obj["CommandLineTemplate"]?.ToString() ?? obj["ExecutablePath"]?.ToString() ?? string.Empty;
                        string targetPath = Win32SignatureApi.ExtractExecutablePath(cmd);

                        list.Add(BuildVerifiedItem(
                            id: $"WMI_CMD_{StableHashHex(name)}",
                            category: "WmiConsumer",
                            name: name,
                            location: @"root\subscription\CommandLineEventConsumer",
                            command: cmd,
                            targetPath: targetPath));
                    }
                    catch { }
                }
            }
        }
        catch { }

        // 2. ActiveScriptEventConsumer (VBScript / JScript fileless WMI persistence)
        try
        {
            using var scriptSearcher = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM ActiveScriptEventConsumer");
            using var scriptResults = scriptSearcher.Get();
            foreach (ManagementObject obj in scriptResults)
            {
                using (obj)
                {
                    try
                    {
                        string name = obj["Name"]?.ToString() ?? "UnknownScriptConsumer";
                        string engine = obj["ScriptingEngine"]?.ToString() ?? "Script";
                        string scriptFile = obj["ScriptFileName"]?.ToString() ?? string.Empty;
                        string inlineText = obj["ScriptText"]?.ToString() ?? string.Empty;
                        string commandDesc = !string.IsNullOrWhiteSpace(scriptFile)
                            ? $"[{engine}] {scriptFile}"
                            : $"[{engine}] Inline Script ({inlineText.Length} chars)";

                        list.Add(BuildVerifiedItem(
                            id: $"WMI_SCR_{StableHashHex(name)}",
                            category: "WmiConsumer",
                            name: name,
                            location: @"root\subscription\ActiveScriptEventConsumer",
                            command: commandDesc,
                            targetPath: scriptFile,
                            explicitTargetType: "Script",
                            extraNote: "WMI ActiveScriptEventConsumer (high-risk fileless script persistence)"));
                    }
                    catch { }
                }
            }
        }
        catch { }

        return list;
    }

    private static PersistenceItem BuildVerifiedItem(
        string id,
        string category,
        string name,
        string location,
        string command,
        string targetPath,
        string fallbackSigner = "",
        bool isEnabled = true,
        string? explicitTargetType = null,
        string? explicitReferencedDll = null,
        string? extraNote = null)
    {
        var primarySig = Win32SignatureApi.VerifyFile(targetPath);

        string targetType = explicitTargetType ?? DetermineTargetType(targetPath);
        string signer = string.IsNullOrEmpty(primarySig.Signer) ? fallbackSigner : primarySig.Signer;
        string effectiveStatus = primarySig.Status;
        string notes = extraNote ?? string.Empty;

        string refDllPath = !string.IsNullOrWhiteSpace(explicitReferencedDll)
            ? explicitReferencedDll
            : Win32SignatureApi.ExtractReferencedPayloadPath(command, targetPath);

        bool dllExists = false;
        string dllSha = string.Empty;
        string dllSigner = string.Empty;
        string dllSigStatus = string.Empty;

        if (!string.IsNullOrWhiteSpace(refDllPath))
        {
            var dllSig = Win32SignatureApi.VerifyFile(refDllPath);
            dllExists = dllSig.FileExists;
            dllSha = dllSig.Sha256;
            dllSigner = dllSig.Signer;
            dllSigStatus = dllSig.Status;

            // If primary binary is a signed Microsoft host (rundll32, regsvr32, svchost, powershell)
            // and the referenced DLL/script fails signature trust, surface the DLL's risk status directly!
            bool primaryIsSignedWrapper = primarySig.Status == "Verified_Microsoft" &&
                Path.GetFileName(targetPath).ToLowerInvariant() is
                    "rundll32.exe" or "regsvr32.exe" or "svchost.exe" or "powershell.exe" or
                    "pwsh.exe" or "wscript.exe" or "cscript.exe" or "mshta.exe" or "cmd.exe";

            if (primaryIsSignedWrapper)
            {
                targetType = "LOLBin+Payload";
                if (dllSig.Status is "Unsigned" or "Untrusted_Root" or "Tampered" or "File_Missing")
                {
                    effectiveStatus = dllSig.Status;
                    signer = $"{signer} -> {dllSig.Signer}";
                    notes = string.IsNullOrEmpty(notes)
                        ? $"Signed launcher invokes {dllSig.Status} target: {Path.GetFileName(refDllPath)}"
                        : notes;
                }
                else if (string.IsNullOrEmpty(notes))
                {
                    notes = $"Verified payload target: {Path.GetFileName(refDllPath)} ({dllSig.Signer})";
                }
            }
        }
        else if (targetPath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                 targetPath.EndsWith(".ocx", StringComparison.OrdinalIgnoreCase) ||
                 targetPath.EndsWith(".cpl", StringComparison.OrdinalIgnoreCase))
        {
            dllExists = primarySig.FileExists;
            dllSha = primarySig.Sha256;
            dllSigner = signer;
            dllSigStatus = primarySig.Status;
            refDllPath = targetPath;
        }

        return new PersistenceItem
        {
            Id = id,
            Category = category,
            Name = name,
            Location = location,
            Command = command,
            TargetPath = targetPath,
            FileExists = primarySig.FileExists,
            Sha256 = primarySig.Sha256,
            Signer = signer,
            SignatureStatus = effectiveStatus,
            IsEnabled = isEnabled,
            TargetType = targetType,
            ReferencedDllPath = refDllPath,
            DllExists = dllExists,
            DllSha256 = dllSha,
            DllSigner = dllSigner,
            DllSignatureStatus = dllSigStatus,
            VerificationNotes = notes
        };
    }

    private static string DetermineTargetType(string path)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        return ext switch
        {
            ".dll" or ".ocx" or ".cpl" => "DLL",
            ".sys" => "KernelDriver",
            ".ps1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".bat" or ".cmd" or ".hta" or ".sct" => "Script",
            _ => "Executable"
        };
    }

    public static string ResolveNativeOrSystemPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;
        string trimmed = rawPath.Trim();

        // Extract quoted binary FIRST before stripping quotes so `"C:\Program Files (x86)\App\app.exe" /svc`
        // does not leave an unmatched quote in the middle of the path.
        string p;
        if (trimmed.StartsWith('"'))
        {
            int closeIdx = trimmed.IndexOf('"', 1);
            p = closeIdx > 1 ? trimmed[1..closeIdx] : trimmed.Trim('"');
        }
        else if (trimmed.StartsWith('\''))
        {
            int closeIdx = trimmed.IndexOf('\'', 1);
            p = closeIdx > 1 ? trimmed[1..closeIdx] : trimmed.Trim('\'');
        }
        else
        {
            p = trimmed;
        }

        p = Environment.ExpandEnvironmentVariables(p).Trim();

        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (p.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase))
        {
            p = p[4..];
        }
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            p = Path.Combine(winDir, p[@"\SystemRoot\".Length..]);
        }
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) ||
                 p.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
        {
            p = Path.Combine(winDir, p);
        }

        string extracted = Win32SignatureApi.ExtractExecutablePath(p);
        if (!string.IsNullOrWhiteSpace(extracted))
        {
            p = extracted;
        }

        if (File.Exists(p)) return p;

        // Windows SCM automatically resolves extensionless ImagePaths (e.g. C:\Windows\System32\ibtsiva -> .exe)
        if (string.IsNullOrEmpty(Path.GetExtension(p)))
        {
            foreach (string ext in new[] { ".exe", ".sys", ".dll" })
            {
                if (File.Exists(p + ext)) return p + ext;
            }
        }

        if (!p.Contains(Path.DirectorySeparatorChar) && !p.Contains(Path.AltDirectorySeparatorChar))
        {
            string sys32 = Path.Combine(Environment.SystemDirectory, p);
            if (File.Exists(sys32)) return sys32;

            string drivers = Path.Combine(Environment.SystemDirectory, "drivers", p);
            if (File.Exists(drivers)) return drivers;

            foreach (string ext in new[] { ".dll", ".exe", ".sys" })
            {
                if (!p.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                {
                    string sys32Ext = Path.Combine(Environment.SystemDirectory, p + ext);
                    if (File.Exists(sys32Ext)) return sys32Ext;
                    string drvExt = Path.Combine(Environment.SystemDirectory, "drivers", p + ext);
                    if (File.Exists(drvExt)) return drvExt;
                }
            }
        }

        return p;
    }

    [SupportedOSPlatform("windows")]
    private static List<PersistenceItem> GetDllAndServicePersistenceEntries(bool includeAllWindows)
    {
        var list = new List<PersistenceItem>();

        // A. AppInit_DLLs (64-bit & 32-bit)
        foreach (var regPath in new[]
        {
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"
        })
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(regPath);
                if (key == null) continue;
                string rawDlls = key.GetValue("AppInit_DLLs")?.ToString() ?? string.Empty;
                int loadFlag = Convert.ToInt32(key.GetValue("LoadAppInit_DLLs") ?? 0);
                if (string.IsNullOrWhiteSpace(rawDlls)) continue;

                foreach (var token in rawDlls.Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string cleanDll = ResolveNativeOrSystemPath(token);
                    list.Add(BuildVerifiedItem(
                        id: $"DLL_APPINIT_{Math.Abs($"{regPath}\\{cleanDll}".GetHashCode())}",
                        category: "DllExtension",
                        name: $"AppInit_DLLs: {Path.GetFileName(cleanDll)}",
                        location: $"HKLM\\{regPath}",
                        command: rawDlls,
                        targetPath: cleanDll,
                        isEnabled: loadFlag != 0,
                        explicitTargetType: "DLL",
                        extraNote: loadFlag != 0 ? "LoadAppInit_DLLs=1 (Active Global DLL Injection)" : "LoadAppInit_DLLs=0 (Currently Disabled)"));
                }
            }
            catch { }
        }

        // B. LSA Security / Authentication / Notification Packages
        try
        {
            const string lsaKeyPath = @"SYSTEM\CurrentControlSet\Control\Lsa";
            using var lsaKey = Registry.LocalMachine.OpenSubKey(lsaKeyPath);
            if (lsaKey != null)
            {
                var standardLsaPkgs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "msv1_0", "kerberos", "wdigest", "tspkg", "pku2u", "negoexts", "cloudap",
                    "schannel", "rassfm", "scecli", "wlbsctrl", "kdcsvc", "sfapm"
                };

                foreach (var valName in new[] { "Security Packages", "Authentication Packages", "Notification Packages" })
                {
                    if (lsaKey.GetValue(valName) is not string[] pkgs) continue;
                    foreach (var pkg in pkgs)
                    {
                        if (string.IsNullOrWhiteSpace(pkg) || pkg == "\"\"") continue;
                        string cleanPkg = pkg.Trim();
                        string dllPath = ResolveNativeOrSystemPath(cleanPkg);
                        var item = BuildVerifiedItem(
                            id: $"DLL_LSA_{Math.Abs($"{valName}\\{cleanPkg}".GetHashCode())}",
                            category: "DllExtension",
                            name: $"LSA ({valName}): {cleanPkg}",
                            location: $"HKLM\\{lsaKeyPath}\\{valName}",
                            command: dllPath,
                            targetPath: dllPath,
                            explicitTargetType: "DLL",
                            extraNote: "Loaded directly into lsass.exe");

                        if (!includeAllWindows &&
                            standardLsaPkgs.Contains(cleanPkg) &&
                            item.SignatureStatus == "Verified_Microsoft")
                        {
                            continue;
                        }
                        list.Add(item);
                    }
                }
            }
        }
        catch { }

        // C. NetSh Helper DLLs
        try
        {
            const string netshPath = @"SOFTWARE\Microsoft\NetSh";
            using var key = Registry.LocalMachine.OpenSubKey(netshPath);
            if (key != null)
            {
                foreach (var valName in key.GetValueNames())
                {
                    string rawVal = key.GetValue(valName)?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(rawVal)) continue;
                    string dllPath = ResolveNativeOrSystemPath(rawVal);
                    var item = BuildVerifiedItem(
                        id: $"DLL_NETSH_{Math.Abs(valName.GetHashCode())}",
                        category: "DllExtension",
                        name: $"NetSh Helper: {valName}",
                        location: $"HKLM\\{netshPath}",
                        command: rawVal,
                        targetPath: dllPath,
                        explicitTargetType: "DLL",
                        extraNote: "Loaded whenever netsh.exe runs");

                    if (!includeAllWindows && item.SignatureStatus == "Verified_Microsoft") continue;
                    list.Add(item);
                }
            }
        }
        catch { }

        // D. Print Monitor DLLs (Spooler persistence)
        try
        {
            const string monitorsPath = @"SYSTEM\CurrentControlSet\Control\Print\Monitors";
            using var monitorsKey = Registry.LocalMachine.OpenSubKey(monitorsPath);
            if (monitorsKey != null)
            {
                foreach (var subName in monitorsKey.GetSubKeyNames())
                {
                    using var sub = monitorsKey.OpenSubKey(subName);
                    string driver = sub?.GetValue("Driver")?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(driver)) continue;
                    string dllPath = ResolveNativeOrSystemPath(driver);
                    var item = BuildVerifiedItem(
                        id: $"DLL_PRINTMON_{Math.Abs(subName.GetHashCode())}",
                        category: "DllExtension",
                        name: $"Print Monitor: {subName}",
                        location: $"HKLM\\{monitorsPath}\\{subName}",
                        command: driver,
                        targetPath: dllPath,
                        explicitTargetType: "DLL",
                        extraNote: "Loaded by spoolsv.exe at SYSTEM boot");

                    if (!includeAllWindows && item.SignatureStatus == "Verified_Microsoft") continue;
                    list.Add(item);
                }
            }
        }
        catch { }

        // E. Image File Execution Options (Debugger hijacks) & SilentProcessExit
        try
        {
            const string ifeoPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            using var ifeoKey = Registry.LocalMachine.OpenSubKey(ifeoPath);
            if (ifeoKey != null)
            {
                foreach (var targetExe in ifeoKey.GetSubKeyNames())
                {
                    using var sub = ifeoKey.OpenSubKey(targetExe);
                    string debugger = sub?.GetValue("Debugger")?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(debugger)) continue;
                    string targetPath = Win32SignatureApi.ExtractExecutablePath(debugger);
                    list.Add(BuildVerifiedItem(
                        id: $"DLL_IFEO_{Math.Abs(targetExe.GetHashCode())}",
                        category: "DllExtension",
                        name: $"IFEO Debugger ({targetExe})",
                        location: $"HKLM\\{ifeoPath}\\{targetExe}",
                        command: debugger,
                        targetPath: targetPath,
                        extraNote: $"Intercepts launch of {targetExe}"));
                }
            }

            const string silentExitPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
            using var seKey = Registry.LocalMachine.OpenSubKey(silentExitPath);
            if (seKey != null)
            {
                foreach (var targetExe in seKey.GetSubKeyNames())
                {
                    using var sub = seKey.OpenSubKey(targetExe);
                    string monitorProc = sub?.GetValue("MonitorProcess")?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(monitorProc)) continue;
                    string targetPath = Win32SignatureApi.ExtractExecutablePath(monitorProc);
                    list.Add(BuildVerifiedItem(
                        id: $"DLL_SILENTEXIT_{Math.Abs(targetExe.GetHashCode())}",
                        category: "DllExtension",
                        name: $"SilentProcessExit ({targetExe})",
                        location: $"HKLM\\{silentExitPath}\\{targetExe}",
                        command: monitorProc,
                        targetPath: targetPath,
                        extraNote: $"Triggered on exit of {targetExe}"));
                }
            }
        }
        catch { }

        // F. Winlogon Notify DLLs & UserInitMprLogonScript
        try
        {
            const string notifyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify";
            using var notifyKey = Registry.LocalMachine.OpenSubKey(notifyPath);
            if (notifyKey != null)
            {
                foreach (var subName in notifyKey.GetSubKeyNames())
                {
                    using var sub = notifyKey.OpenSubKey(subName);
                    string dllName = sub?.GetValue("DllName")?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(dllName)) continue;
                    string dllPath = ResolveNativeOrSystemPath(dllName);
                    list.Add(BuildVerifiedItem(
                        id: $"DLL_WLNOTIFY_{Math.Abs(subName.GetHashCode())}",
                        category: "DllExtension",
                        name: $"Winlogon Notify: {subName}",
                        location: $"HKLM\\{notifyPath}\\{subName}",
                        command: dllName,
                        targetPath: dllPath,
                        explicitTargetType: "DLL"));
                }
            }

            using var envKey = Registry.CurrentUser.OpenSubKey(@"Environment");
            string logonScript = envKey?.GetValue("UserInitMprLogonScript")?.ToString() ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(logonScript))
            {
                string targetPath = Win32SignatureApi.ExtractExecutablePath(logonScript);
                list.Add(BuildVerifiedItem(
                    id: $"DLL_LOGONSCRIPT_{Math.Abs(logonScript.GetHashCode())}",
                    category: "DllExtension",
                    name: "UserInitMprLogonScript",
                    location: @"HKCU\Environment",
                    command: logonScript,
                    targetPath: targetPath));
            }
        }
        catch { }

        // G. Windows Services (Parameters\ServiceDll + 3rd-Party/Unsigned Services & Drivers)
        try
        {
            const string servicesPath = @"SYSTEM\CurrentControlSet\Services";
            using var servicesKey = Registry.LocalMachine.OpenSubKey(servicesPath);
            if (servicesKey != null)
            {
                foreach (var svcName in servicesKey.GetSubKeyNames())
                {
                    try
                    {
                        using var svcKey = servicesKey.OpenSubKey(svcName);
                        if (svcKey == null) continue;

                        int startMode = Convert.ToInt32(svcKey.GetValue("Start") ?? 3);
                        string imagePath = svcKey.GetValue("ImagePath")?.ToString() ?? string.Empty;
                        using var paramKey = svcKey.OpenSubKey("Parameters");
                        string serviceDll = paramKey?.GetValue("ServiceDll")?.ToString() ?? string.Empty;

                        if (string.IsNullOrWhiteSpace(serviceDll) && string.IsNullOrWhiteSpace(imagePath))
                        {
                            continue;
                        }

                        bool isHostedDll = !string.IsNullOrWhiteSpace(serviceDll);
                        string resolvedTarget = isHostedDll
                            ? ResolveNativeOrSystemPath(serviceDll)
                            : ResolveNativeOrSystemPath(imagePath);

                        if (string.IsNullOrWhiteSpace(resolvedTarget)) continue;

                        // Fast pre-filter for default mode to avoid slow checks on built-in OS drivers/System32 bins unless unsigned
                        bool isWindowsCorePath =
                            resolvedTarget.Contains(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase) ||
                            resolvedTarget.Contains(@"\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase) ||
                            resolvedTarget.Contains(@"\Windows\WinSxS\", StringComparison.OrdinalIgnoreCase);

                        var sig = Win32SignatureApi.VerifyFile(resolvedTarget);
                        bool isHighRisk = sig.Status is "Unsigned" or "Tampered" or "Untrusted_Root" or "File_Missing";

                        if (!includeAllWindows && isWindowsCorePath && !isHighRisk)
                        {
                            continue;
                        }

                        string typeLabel = isHostedDll
                            ? "HostedDLL"
                            : resolvedTarget.EndsWith(".sys", StringComparison.OrdinalIgnoreCase) ? "KernelDriver" : "Service";

                        list.Add(BuildVerifiedItem(
                            id: $"DLL_SVC_{Math.Abs(svcName.GetHashCode())}",
                            category: "DllExtension",
                            name: isHostedDll ? $"ServiceDLL: {svcName}" : $"Service: {svcName}",
                            location: $"HKLM\\{servicesPath}\\{svcName}",
                            command: isHostedDll ? $"{imagePath} -> {serviceDll}" : imagePath,
                            targetPath: resolvedTarget,
                            isEnabled: startMode <= 2,
                            explicitTargetType: typeLabel,
                            explicitReferencedDll: isHostedDll ? resolvedTarget : null,
                            extraNote: isHostedDll
                                ? $"svchost ServiceDll (Start={startMode})"
                                : $"Windows Service/Driver (Start={startMode})"));
                    }
                    catch { }
                }
            }
        }
        catch { }

        return list;
    }

    public record DeletePersistenceRequest(string Category, string Location, string Name, string TargetPath);

    private static readonly HashSet<string> ProtectedPersistenceEntries = new(StringComparer.OrdinalIgnoreCase)
    {
        "rpcss", "dcomlaunch", "cryptsvc", "windefend", "lanmanworkstation", "lanmanserver",
        "dnscache", "dhcp", "eventlog", "nsi", "bfe", "mpssvc", "securityhealthservice",
        "userinit", "shell", "tcpip", "schedule", "plugplay", "power", "lsm", "samss",
        "winmgmt", "trustedinstaller", "msiserver", "wuauserv", "bits", "w32time", "audiosrv",
        "netlogon", "profsvc", "gpsvc", "brokerinfrastructure", "systemeventsbroker",
        "coremessagingregistrar", "staterepository", "appinfo", "vss", "spooler"
    };

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, (RegistryKey Root, string SubKey)>? _allowedRegistryDeleteLocations;

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, (RegistryKey Root, string SubKey)> GetAllowedRegistryDeleteLocations() =>
        _allowedRegistryDeleteLocations ??= new Dictionary<string, (RegistryKey Root, string SubKey)>(StringComparer.OrdinalIgnoreCase)
        {
            [@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"] = (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            [@"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"] = (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            [@"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"] = (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
            [@"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"] = (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            [@"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce"] = (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            [@"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"] = (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
            [@"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"] = (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            [@"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"] = (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce")
        };

    private static readonly char[] DangerousInputChars = ['"', '\'', ';', '&', '|', '<', '>', '`', '$', '%', '*', '?', '\r', '\n', '\0'];

    public static bool IsProtectedPersistenceEntry(string? entryName)
    {
        if (string.IsNullOrWhiteSpace(entryName)) return false;
        string normalized = entryName.Trim();

        foreach (string prefix in new[] { "Service: ", "ServiceDLL: ", "NetSh Helper: ", "Print Monitor: ", "Winlogon Notify: " })
        {
            if (normalized.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                normalized = normalized[prefix.Length..].Trim();
                break;
            }
        }

        return ProtectedPersistenceEntries.Contains(normalized);
    }

    [SupportedOSPlatform("windows")]
    public static bool ValidateRegistryDeleteTarget(
        string? location,
        string? valueName,
        out RegistryKey? root,
        out string subKey,
        out string error)
    {
        root = null;
        subKey = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(location) || string.IsNullOrWhiteSpace(valueName))
        {
            error = "Invalid registry deletion request: location and value name are required.";
            return false;
        }

        string trimmedLoc = location.Trim().TrimEnd('\\');
        string trimmedVal = valueName.Trim();

        if (trimmedLoc.Contains("..") || trimmedVal.Any(char.IsControl) || trimmedVal.Contains('\0'))
        {
            error = "Refused: Registry location or value name contains disallowed characters or traversal.";
            return false;
        }

        if (IsProtectedPersistenceEntry(trimmedVal))
        {
            error = $"Refused: '{trimmedVal}' is a protected Windows logon/system entry and cannot be deleted.";
            return false;
        }

        if (!GetAllowedRegistryDeleteLocations().TryGetValue(trimmedLoc, out var target))
        {
            error = $"Refused: Registry location '{trimmedLoc}' is not in the explicit persistence deletion allowlist.";
            return false;
        }

        root = target.Root;
        subKey = target.SubKey;
        return true;
    }

    [SupportedOSPlatform("windows")]
    public static bool ValidateDllExtensionDeleteTarget(
        DeletePersistenceRequest req,
        out RegistryKey? root,
        out string subKey,
        out string valueName,
        out bool clearValueOnly,
        out string error)
    {
        root = null;
        subKey = string.Empty;
        valueName = string.Empty;
        clearValueOnly = false;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(req.Location) || string.IsNullOrWhiteSpace(req.Name))
        {
            error = "Invalid DLL extension deletion request: location and name are required.";
            return false;
        }

        string loc = req.Location.Trim().TrimEnd('\\');
        if (loc.Contains("..") || loc.Any(char.IsControl) || req.Name.Any(char.IsControl))
        {
            error = "Refused: DLL extension deletion request contains disallowed characters or traversal.";
            return false;
        }

        if (loc.Equals(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", StringComparison.OrdinalIgnoreCase))
        {
            root = Registry.LocalMachine;
            subKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
            valueName = "AppInit_DLLs";
            clearValueOnly = true;
            return true;
        }

        if (loc.Equals(@"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", StringComparison.OrdinalIgnoreCase))
        {
            root = Registry.LocalMachine;
            subKey = @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows";
            valueName = "AppInit_DLLs";
            clearValueOnly = true;
            return true;
        }

        const string ifeoPrefix = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\";
        if (loc.StartsWith(ifeoPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string exeSubkey = loc[ifeoPrefix.Length..];
            if (!IsSafeSingleSubkeyExeName(exeSubkey))
            {
                error = $"Refused: Invalid IFEO target executable subkey '{exeSubkey}'.";
                return false;
            }
            root = Registry.LocalMachine;
            subKey = $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exeSubkey}";
            valueName = "Debugger";
            return true;
        }

        const string silentExitPrefix = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\";
        if (loc.StartsWith(silentExitPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string exeSubkey = loc[silentExitPrefix.Length..];
            if (!IsSafeSingleSubkeyExeName(exeSubkey))
            {
                error = $"Refused: Invalid SilentProcessExit target executable subkey '{exeSubkey}'.";
                return false;
            }
            root = Registry.LocalMachine;
            subKey = $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{exeSubkey}";
            valueName = "MonitorProcess";
            return true;
        }

        if (loc.Equals(@"HKLM\SOFTWARE\Microsoft\NetSh", StringComparison.OrdinalIgnoreCase))
        {
            string valName = req.Name.StartsWith("NetSh Helper: ", StringComparison.OrdinalIgnoreCase)
                ? req.Name["NetSh Helper: ".Length..].Trim()
                : req.Name.Trim();
            if (string.IsNullOrWhiteSpace(valName) || valName.Contains('\\') || valName.Contains('/') || valName.Contains(".."))
            {
                error = "Refused: Invalid NetSh helper value name.";
                return false;
            }
            root = Registry.LocalMachine;
            subKey = @"SOFTWARE\Microsoft\NetSh";
            valueName = valName;
            return true;
        }

        if (loc.Equals(@"HKCU\Environment", StringComparison.OrdinalIgnoreCase) &&
            req.Name.Equals("UserInitMprLogonScript", StringComparison.OrdinalIgnoreCase))
        {
            root = Registry.CurrentUser;
            subKey = "Environment";
            valueName = "UserInitMprLogonScript";
            return true;
        }

        error = "Refused: Direct deletion of core Windows Services / LSA / Print Monitor / non-allowlisted keys is safety-locked.";
        return false;
    }

    private static bool IsSafeSingleSubkeyExeName(string subkey)
    {
        if (string.IsNullOrWhiteSpace(subkey) || subkey.Length > 128) return false;
        if (subkey.Contains('\\') || subkey.Contains('/') || subkey.Contains("..") || subkey.IndexOfAny(DangerousInputChars) >= 0)
            return false;
        return subkey.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
    }

    public static bool ResolveSafeStartupFilePath(
        string? location,
        string? fileName,
        out string resolvedPath,
        out string error,
        string? overrideUserStartupDir = null,
        string? overrideCommonStartupDir = null)
    {
        resolvedPath = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(location) || string.IsNullOrWhiteSpace(fileName))
        {
            error = "Invalid startup file deletion request: location and file name are required.";
            return false;
        }

        string baseDir;
        if (location.Equals("All Users Startup", StringComparison.OrdinalIgnoreCase))
        {
            baseDir = overrideCommonStartupDir ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        }
        else if (location.Equals("User Startup", StringComparison.OrdinalIgnoreCase))
        {
            baseDir = overrideUserStartupDir ?? Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        }
        else
        {
            error = $"Refused: Startup location '{location}' is not in the explicit startup folder allowlist.";
            return false;
        }

        string trimmedFile = fileName.Trim();
        if (trimmedFile.Contains("..") ||
            trimmedFile.Contains('\\') ||
            trimmedFile.Contains('/') ||
            trimmedFile.Contains(':') ||
            trimmedFile.IndexOfAny(DangerousInputChars) >= 0 ||
            trimmedFile.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
            !string.Equals(Path.GetFileName(trimmedFile), trimmedFile, StringComparison.Ordinal))
        {
            error = $"Refused: Startup file name '{trimmedFile}' contains path traversal or invalid characters.";
            return false;
        }

        if (trimmedFile.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
        {
            error = "Refused: desktop.ini cannot be deleted.";
            return false;
        }

        string canonicalBase = Path.GetFullPath(baseDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string candidate = Path.GetFullPath(Path.Combine(canonicalBase, trimmedFile));

        if (!candidate.StartsWith(canonicalBase, StringComparison.OrdinalIgnoreCase))
        {
            error = "Refused: Resolved startup path escapes the allowlisted Startup directory (path traversal blocked).";
            return false;
        }

        if (!File.Exists(candidate) && !trimmedFile.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            string lnkCandidate = Path.GetFullPath(Path.Combine(canonicalBase, trimmedFile + ".lnk"));
            if (lnkCandidate.StartsWith(canonicalBase, StringComparison.OrdinalIgnoreCase) && File.Exists(lnkCandidate))
            {
                candidate = lnkCandidate;
            }
        }

        if (File.Exists(candidate))
        {
            var attrs = File.GetAttributes(candidate);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                error = "Refused: Startup entry is a symbolic link/reparse point and will not be followed for deletion.";
                return false;
            }
        }

        resolvedPath = candidate;
        return true;
    }

    public static bool ValidateScheduledTaskPath(string? taskPath, out string normalizedTaskPath, out string error)
    {
        normalizedTaskPath = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(taskPath))
        {
            error = "Invalid scheduled task path: task path is required.";
            return false;
        }

        string trimmed = taskPath.Trim();
        if (trimmed.Length < 2 || trimmed.Length > 260)
        {
            error = "Refused: Scheduled task path length is out of allowed bounds.";
            return false;
        }

        if (!trimmed.StartsWith('\\'))
        {
            error = "Refused: Scheduled task path must be a rooted Task Scheduler path starting with '\\'.";
            return false;
        }

        if (trimmed.Contains("..") || trimmed.Contains('/') || trimmed.IndexOfAny(DangerousInputChars) >= 0 || trimmed.Any(char.IsControl))
        {
            error = "Refused: Scheduled task path contains disallowed metacharacters or traversal.";
            return false;
        }

        foreach (char c in trimmed)
        {
            if (!(char.IsLetterOrDigit(c) || c is '\\' or ' ' or '_' or '.' or '-' or '(' or ')'))
            {
                error = $"Refused: Scheduled task path contains unsupported character '{c}'.";
                return false;
            }
        }

        if (trimmed.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
        {
            error = "Refused: Deletion of core Windows system scheduled tasks under '\\Microsoft\\Windows\\' is safety-locked.";
            return false;
        }

        normalizedTaskPath = trimmed;
        return true;
    }

    public static bool ValidateWmiConsumerName(string? consumerName, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(consumerName))
        {
            error = "Invalid WMI consumer name: name is required.";
            return false;
        }

        string trimmed = consumerName.Trim();
        if (trimmed.Length > 128 || trimmed.IndexOfAny(DangerousInputChars) >= 0 || trimmed.Contains('\\') || trimmed.Contains('/') || trimmed.Any(char.IsControl))
        {
            error = "Refused: WMI consumer name contains disallowed characters.";
            return false;
        }

        foreach (char c in trimmed)
        {
            if (!(char.IsLetterOrDigit(c) || c is ' ' or '_' or '.' or '-'))
            {
                error = $"Refused: WMI consumer name contains unsupported character '{c}'.";
                return false;
            }
        }

        return true;
    }

    public static bool CreatePersistenceBackup(DeletePersistenceRequest req, out string backupPath)
    {
        backupPath = string.Empty;
        try
        {
            string backupDir = Path.Combine(PlatformPaths.GetAppDataDirectory(), "Backups", "Persistence");
            if (!Directory.Exists(backupDir))
            {
                Directory.CreateDirectory(backupDir);
            }

            string rawName = Path.GetFileName(req.Name ?? "entry");
            string safeName = string.Join("_", rawName.Split(Path.GetInvalidFileNameChars())).Replace("..", "_");
            if (string.IsNullOrWhiteSpace(safeName)) safeName = "entry";
            if (safeName.Length > 64) safeName = safeName[..64];
            backupPath = Path.Combine(backupDir, $"backup_{safeName}_{DateTime.UtcNow:yyyyMMdd_HHmmss}.json");

            var backupPayload = new
            {
                Request = req,
                BackupTimestamp = DateTime.UtcNow,
                MachineName = Environment.MachineName,
                OsVersion = Environment.OSVersion.ToString()
            };

            File.WriteAllText(backupPath, System.Text.Json.JsonSerializer.Serialize(backupPayload, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PersistenceBackup] Warning creating backup: {ex.Message}");
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    public static bool ValidateServiceDeleteTarget(
        DeletePersistenceRequest req,
        out string serviceName,
        out string error)
    {
        serviceName = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(req.Location) || string.IsNullOrWhiteSpace(req.Name))
        {
            error = "Invalid service deletion request: location and name are required.";
            return false;
        }

        string loc = req.Location.Trim().TrimEnd('\\');
        const string svcPrefix = @"HKLM\SYSTEM\CurrentControlSet\Services\";
        if (!loc.StartsWith(svcPrefix, StringComparison.OrdinalIgnoreCase))
        {
            error = "Refused: Not a Windows Service registry location.";
            return false;
        }

        string subkey = loc[svcPrefix.Length..];
        if (string.IsNullOrWhiteSpace(subkey) ||
            subkey.Length > 128 ||
            subkey.Contains('\\') ||
            subkey.Contains('/') ||
            subkey.Contains("..") ||
            subkey.IndexOfAny(DangerousInputChars) >= 0 ||
            subkey.Any(char.IsControl))
        {
            error = $"Refused: Invalid Windows Service name '{subkey}'.";
            return false;
        }

        foreach (char c in subkey)
        {
            if (!(char.IsLetterOrDigit(c) || c is '_' or '.' or '-'))
            {
                error = $"Refused: Service name contains unsupported character '{c}'.";
                return false;
            }
        }

        string cleanReqName = req.Name.Trim();
        if (cleanReqName.StartsWith("Service: ", StringComparison.OrdinalIgnoreCase))
            cleanReqName = cleanReqName["Service: ".Length..].Trim();
        else if (cleanReqName.StartsWith("ServiceDLL: ", StringComparison.OrdinalIgnoreCase))
            cleanReqName = cleanReqName["ServiceDLL: ".Length..].Trim();

        if (!string.Equals(cleanReqName, subkey, StringComparison.OrdinalIgnoreCase))
        {
            error = $"Refused: Service name '{cleanReqName}' does not match registry key '{subkey}'.";
            return false;
        }

        if (IsProtectedPersistenceEntry(subkey))
        {
            error = $"Refused: '{subkey}' is a protected core Windows service and is safety-locked.";
            return false;
        }

        // Refuse deletion of verified Microsoft Windows OS binaries living inside System32/SysWOW64/WinSxS
        try
        {
            using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{subkey}");
            if (svcKey != null)
            {
                string imagePath = svcKey.GetValue("ImagePath")?.ToString() ?? string.Empty;
                using var paramKey = svcKey.OpenSubKey("Parameters");
                string serviceDll = paramKey?.GetValue("ServiceDll")?.ToString() ?? string.Empty;
                string resolved = !string.IsNullOrWhiteSpace(serviceDll)
                    ? ResolveNativeOrSystemPath(serviceDll)
                    : ResolveNativeOrSystemPath(imagePath);

                if (!string.IsNullOrWhiteSpace(resolved) && File.Exists(resolved))
                {
                    bool isWindowsCorePath =
                        resolved.Contains(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase) ||
                        resolved.Contains(@"\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase) ||
                        resolved.Contains(@"\Windows\WinSxS\", StringComparison.OrdinalIgnoreCase);

                    if (isWindowsCorePath)
                    {
                        var sig = Win32SignatureApi.VerifyFile(resolved);
                        if (sig.Status == "Verified_Microsoft")
                        {
                            error = $"Refused: Core Microsoft Windows service '{subkey}' is safety-locked.";
                            return false;
                        }
                    }
                }
            }
        }
        catch { }

        serviceName = subkey;
        return true;
    }

    [SupportedOSPlatform("windows")]
    private static bool DeleteWindowsService(string serviceName, out string error)
    {
        error = string.Empty;
        try
        {
            string scPath = Path.Combine(Environment.SystemDirectory, "sc.exe");

            // Best-effort stop first (ignore error if service is already stopped or orphaned)
            try
            {
                var stopPsi = new ProcessStartInfo
                {
                    FileName = scPath,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                stopPsi.ArgumentList.Add("stop");
                stopPsi.ArgumentList.Add(serviceName);
                using var stopProc = Process.Start(stopPsi);
                stopProc?.WaitForExit(3000);
            }
            catch { }

            var delPsi = new ProcessStartInfo
            {
                FileName = scPath,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            delPsi.ArgumentList.Add("delete");
            delPsi.ArgumentList.Add(serviceName);

            using var proc = Process.Start(delPsi);
            if (proc == null)
            {
                error = "Failed to launch sc.exe";
                return false;
            }

            Task<string> stdOutTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> stdErrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                error = "sc.exe delete timed out after 5000ms.";
                return false;
            }

            string stdOut = stdOutTask.GetAwaiter().GetResult();
            string stdErr = stdErrTask.GetAwaiter().GetResult();

            if (proc.ExitCode == 0)
            {
                return true;
            }

            // Exit code 1060 = ERROR_SERVICE_DOES_NOT_EXIST in SCM (e.g. orphaned registry-only leftover key)
            if (proc.ExitCode == 1060)
            {
                try
                {
                    Registry.LocalMachine.DeleteSubKeyTree($@"SYSTEM\CurrentControlSet\Services\{serviceName}", throwOnMissingSubKey: false);
                    return true;
                }
                catch (Exception regEx)
                {
                    error = $"Registry cleanup failed: {regEx.Message}";
                    return false;
                }
            }

            error = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
            if (string.IsNullOrWhiteSpace(error))
            {
                error = $"sc.exe delete exited with code {proc.ExitCode} (ensure backend is running as Administrator).";
            }
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool DeletePersistenceEntry(DeletePersistenceRequest req, out string error)
    {
        error = string.Empty;
        InvalidateCache();

        if (OperatingSystem.IsLinux())
        {
            if (LinuxPersistenceApi.IsProtectedLinuxEntry(req.Name))
            {
                error = $"Refused: '{req.Name}' is a protected core Linux service/persistence entry and is safety-locked.";
                return false;
            }
            CreatePersistenceBackup(req, out _);
            return LinuxPersistenceApi.DeletePersistenceEntry(req, out error);
        }

        if (!OperatingSystem.IsWindows())
        {
            error = "Persistence remediation is supported on Windows and Linux.";
            return false;
        }

        return DeleteWindowsPersistenceEntry(req, out error);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool DeleteWindowsPersistenceEntry(DeletePersistenceRequest req, out string error)
    {
        error = string.Empty;

        // Safety verification: Never delete essential Windows core services or logon entries
        if (IsProtectedPersistenceEntry(req.Name))
        {
            error = $"Refused: '{req.Name}' is an essential Windows operating system service/persistence entry and cannot be deleted.";
            return false;
        }

        try
        {
            if (req.Category.Equals("Registry", StringComparison.OrdinalIgnoreCase))
            {
                if (!ValidateRegistryDeleteTarget(req.Location, req.Name, out var root, out var subKey, out error) || root == null)
                    return false;
                CreatePersistenceBackup(req, out _);
                return DeleteValidatedRegistryValue(root, subKey, req.Name.Trim(), out error);
            }
            else if (req.Category.Equals("StartupFolder", StringComparison.OrdinalIgnoreCase))
            {
                if (!ResolveSafeStartupFilePath(req.Location, req.Name, out string safePath, out error))
                    return false;
                CreatePersistenceBackup(req, out _);
                return DeleteValidatedStartupFile(safePath, out error);
            }
            else if (req.Category.Equals("ScheduledTask", StringComparison.OrdinalIgnoreCase))
            {
                if (!ValidateScheduledTaskPath(req.Location, out string normalizedTaskPath, out error))
                    return false;
                CreatePersistenceBackup(req, out _);
                return DeleteScheduledTask(normalizedTaskPath, out error);
            }
            else if (req.Category.Equals("WmiConsumer", StringComparison.OrdinalIgnoreCase))
            {
                if (!ValidateWmiConsumerName(req.Name, out error))
                    return false;
                CreatePersistenceBackup(req, out _);
                return DeleteWmiConsumer(req.Name.Trim(), out error);
            }
            else if (req.Category.Equals("DllExtension", StringComparison.OrdinalIgnoreCase))
            {
                if (req.Location?.Trim().StartsWith(@"HKLM\SYSTEM\CurrentControlSet\Services\", StringComparison.OrdinalIgnoreCase) == true)
                {
                    if (!ValidateServiceDeleteTarget(req, out string svcName, out error))
                        return false;
                    CreatePersistenceBackup(req, out _);
                    return DeleteWindowsService(svcName, out error);
                }

                if (!ValidateDllExtensionDeleteTarget(req, out var root, out var subKey, out var valueName, out bool clearValueOnly, out error) || root == null)
                    return false;
                CreatePersistenceBackup(req, out _);
                return clearValueOnly
                    ? ClearRegistryValue(root, subKey, valueName, out error)
                    : DeleteValidatedRegistryValue(root, subKey, valueName, out error);
            }
            else
            {
                error = $"Unsupported persistence category: {req.Category}";
                return false;
            }
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool ClearRegistryValue(RegistryKey root, string subKey, string valueName, out string error)
    {
        error = string.Empty;
        try
        {
            using var key = root.OpenSubKey(subKey, writable: true);
            if (key == null)
            {
                error = $"Registry key '{subKey}' not found or access denied.";
                return false;
            }
            key.SetValue(valueName, string.Empty);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool DeleteValidatedRegistryValue(RegistryKey root, string subKey, string valueName, out string error)
    {
        error = string.Empty;
        try
        {
            using var key = root.OpenSubKey(subKey, writable: true);
            if (key == null)
            {
                error = $"Registry key '{subKey}' not found or access denied.";
                return false;
            }

            key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static bool DeleteValidatedStartupFile(string safePath, out string error)
    {
        error = string.Empty;
        try
        {
            if (File.Exists(safePath))
            {
                File.Delete(safePath);
            }
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static bool DeleteScheduledTask(string normalizedTaskPath, out string error)
    {
        error = string.Empty;
        try
        {
            string schtasksPath = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
            var psi = new ProcessStartInfo
            {
                FileName = schtasksPath,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("/delete");
            psi.ArgumentList.Add("/tn");
            psi.ArgumentList.Add(normalizedTaskPath);
            psi.ArgumentList.Add("/f");

            using var proc = Process.Start(psi);
            if (proc == null)
            {
                error = "Failed to launch schtasks.exe";
                return false;
            }

            Task<string> stdOutTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> stdErrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                error = "schtasks.exe timed out after 5000ms.";
                return false;
            }

            string stdOut = stdOutTask.GetAwaiter().GetResult();
            string stdErr = stdErrTask.GetAwaiter().GetResult();

            if (proc.ExitCode != 0)
            {
                error = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool DeleteWmiConsumer(string consumerName, out string error)
    {
        error = string.Empty;
        try
        {
            // Never interpolate untrusted input into WQL; enumerate static queries and compare in managed code
            foreach (string wmiClass in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" })
            {
                using var searcher = new ManagementObjectSearcher(@"root\subscription", $"SELECT * FROM {wmiClass}");
                using var results = searcher.Get();
                foreach (ManagementObject obj in results)
                {
                    using (obj)
                    {
                        string? name = obj["Name"]?.ToString();
                        if (string.Equals(name, consumerName, StringComparison.OrdinalIgnoreCase))
                        {
                            obj.Delete();
                            return true;
                        }
                    }
                }
            }

            error = $"WMI Consumer '{consumerName}' not found.";
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static (string TargetPath, string Arguments) ResolveShortcutDetails(string shortcutPath)
    {
        object? shellObj = null;
        object? shortcutObj = null;
        try
        {
            Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType != null)
            {
                shellObj = Activator.CreateInstance(shellType);
                if (shellObj != null)
                {
                    dynamic shell = shellObj;
                    shortcutObj = shell.CreateShortcut(shortcutPath);
                    dynamic? shortcut = shortcutObj;
                    string target = shortcut?.TargetPath?.ToString() ?? string.Empty;
                    string args = shortcut?.Arguments?.ToString() ?? string.Empty;
                    if (!string.IsNullOrEmpty(target)) return (target, args);
                }
            }
        }
        catch { }
        finally
        {
            if (shortcutObj != null && System.Runtime.InteropServices.Marshal.IsComObject(shortcutObj))
            {
                try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shortcutObj); } catch { }
            }
            if (shellObj != null && System.Runtime.InteropServices.Marshal.IsComObject(shellObj))
            {
                try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shellObj); } catch { }
            }
        }
        return (shortcutPath, string.Empty);
    }

    private static List<string> ParseCsvLine(string line)
    {
        var result = new List<string>();
        bool inQuotes = false;
        int start = 0;

        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] == '\"')
            {
                inQuotes = !inQuotes;
            }
            else if (line[i] == ',' && !inQuotes)
            {
                result.Add(line.Substring(start, i - start).Trim('\"'));
                start = i + 1;
            }
        }

        if (start <= line.Length)
        {
            result.Add(line.Substring(start).Trim('\"'));
        }

        return result;
    }
}
