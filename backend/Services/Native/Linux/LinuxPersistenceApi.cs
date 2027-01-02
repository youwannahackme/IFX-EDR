using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux persistence &amp; autoruns inspector and safe remediator.
/// Maps Linux persistence mechanisms onto the exact existing PersistenceItem categories
/// (Registry, StartupFolder, ScheduledTask, DllExtension) so the frontend UI works seamlessly:
/// - StartupFolder: XDG Autostart (*.desktop) &amp; user/system shell startup profiles
/// - ScheduledTask: Cron tables (/etc/crontab, /etc/cron.d/*, user crontabs) &amp; systemd timers
/// - DllExtension: /etc/ld.so.preload (Linux AppInit_DLLs equivalent) &amp; systemd services
/// - Registry: SSH authorized_keys &amp; udev RUN+= rules (host config persistence)
/// </summary>
public static partial class LinuxPersistenceApi
{
    private static readonly HashSet<string> ProtectedLinuxServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "systemd-journald", "systemd-udevd", "systemd-logind", "systemd-resolved",
        "systemd-timesyncd", "systemd-networkd", "systemd-machined", "dbus", "dbus-broker",
        "ssh", "sshd", "networkmanager", "wpa_supplicant", "polkit", "gdm", "gdm3",
        "sddm", "lightdm", "cron", "crond", "rsyslog", "auditd", "getty", "ufw",
        "nftables", "firewalld", "sysguard", "apparmor"
    };

    public static bool IsProtectedLinuxEntry(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        string clean = name.Trim();
        if (clean.StartsWith("Service: ", StringComparison.OrdinalIgnoreCase))
            clean = clean["Service: ".Length..].Trim();
        if (clean.EndsWith(".service", StringComparison.OrdinalIgnoreCase))
            clean = clean[..^".service".Length];
        if (clean.EndsWith(".timer", StringComparison.OrdinalIgnoreCase))
            clean = clean[..^".timer".Length];

        return ProtectedLinuxServices.Contains(clean) ||
               clean.StartsWith("systemd-", StringComparison.OrdinalIgnoreCase) ||
               clean.StartsWith("getty@", StringComparison.OrdinalIgnoreCase);
    }

    public static List<Win32PersistenceApi.PersistenceItem> GetAllPersistenceItems(bool includeSystem = false)
    {
        var items = new List<Win32PersistenceApi.PersistenceItem>();

        items.AddRange(GetXdgAutostartEntries());
        items.AddRange(GetCronEntries());
        items.AddRange(GetSystemdUnitEntries(includeSystem));
        items.AddRange(GetLdPreloadEntries());
        items.AddRange(GetUdevAndSshEntries());

        return items;
    }

    private static List<Win32PersistenceApi.PersistenceItem> GetXdgAutostartEntries()
    {
        var list = new List<Win32PersistenceApi.PersistenceItem>();
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string xdgConfig = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } cfg
            ? cfg.Trim()
            : Path.Combine(home, ".config");

        var dirs = new List<(string Dir, string Scope)>
        {
            (Path.Combine(xdgConfig, "autostart"), "User XDG Autostart"),
            ("/etc/xdg/autostart", "System XDG Autostart")
        };

        foreach (var (dir, scope) in dirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (string file in Directory.EnumerateFiles(dir, "*.desktop"))
                {
                    try
                    {
                        var parsed = ParseDesktopAutostartFile(File.ReadLines(file), file, scope);
                        if (parsed != null)
                        {
                            list.Add(BuildLinuxVerifiedItem(
                                parsed.Value.Id,
                                "StartupFolder",
                                parsed.Value.Name,
                                file,
                                parsed.Value.Exec,
                                LinuxSignatureApi.ExtractExecutablePath(parsed.Value.Exec),
                                targetType: "Executable",
                                isEnabled: parsed.Value.Enabled));
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        return list;
    }

    public static (string Id, string Name, string Exec, bool Enabled)? ParseDesktopAutostartFile(
        IEnumerable<string> lines,
        string filePath,
        string scope)
    {
        string? name = null;
        string? exec = null;
        bool hidden = false;
        bool enabled = true;
        bool inDesktopEntry = false;

        foreach (string rawLine in lines)
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            if (line.StartsWith('['))
            {
                inDesktopEntry = line.Equals("[Desktop Entry]", StringComparison.OrdinalIgnoreCase);
                continue;
            }
            if (!inDesktopEntry) continue;

            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            string key = line[..eq].Trim();
            string val = line[(eq + 1)..].Trim();

            if (key.Equals("Name", StringComparison.Ordinal) && name == null) name = val;
            else if (key.Equals("Exec", StringComparison.Ordinal)) exec = val;
            else if (key.Equals("Hidden", StringComparison.Ordinal)) hidden = val.Equals("true", StringComparison.OrdinalIgnoreCase);
            else if (key.Equals("X-GNOME-Autostart-enabled", StringComparison.Ordinal)) enabled = !val.Equals("false", StringComparison.OrdinalIgnoreCase);
        }

        if (string.IsNullOrWhiteSpace(exec)) return null;
        string displayName = string.IsNullOrWhiteSpace(name) ? Path.GetFileName(filePath) : $"{name} ({Path.GetFileName(filePath)})";
        return ($"XDG_{StableHashHex(filePath)}", displayName, exec, !hidden && enabled);
    }

    private static List<Win32PersistenceApi.PersistenceItem> GetCronEntries()
    {
        var list = new List<Win32PersistenceApi.PersistenceItem>();

        var cronFiles = new List<(string FilePath, bool HasUserColumn)>
        {
            ("/etc/crontab", true)
        };

        if (Directory.Exists("/etc/cron.d"))
        {
            try
            {
                foreach (string f in Directory.EnumerateFiles("/etc/cron.d"))
                    cronFiles.Add((f, true));
            }
            catch { }
        }

        foreach (string spoolDir in new[] { "/var/spool/cron/crontabs", "/var/spool/cron" })
        {
            if (!Directory.Exists(spoolDir)) continue;
            try
            {
                foreach (string f in Directory.EnumerateFiles(spoolDir))
                    cronFiles.Add((f, false));
            }
            catch { }
        }

        foreach (var (filePath, hasUserColumn) in cronFiles)
        {
            if (!File.Exists(filePath)) continue;
            try
            {
                int idx = 0;
                foreach (var job in ParseCronFileLines(File.ReadLines(filePath), hasUserColumn))
                {
                    idx++;
                    string target = LinuxSignatureApi.ExtractExecutablePath(job.Command);
                    list.Add(BuildLinuxVerifiedItem(
                        $"CRON_{StableHashHex($"{filePath}#{idx}#{job.Command}")}",
                        "ScheduledTask",
                        $"{Path.GetFileName(filePath)} [{job.Schedule}]",
                        filePath,
                        job.Command,
                        target,
                        targetType: "Script"));
                }
            }
            catch { }
        }

        // Also enumerate /etc/cron.{hourly,daily,weekly,monthly} scripts
        foreach (string periodicDir in new[] { "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly" })
        {
            if (!Directory.Exists(periodicDir)) continue;
            try
            {
                foreach (string script in Directory.EnumerateFiles(periodicDir))
                {
                    string fileName = Path.GetFileName(script);
                    if (fileName.StartsWith('.')) continue;
                    list.Add(BuildLinuxVerifiedItem(
                        $"CRONSCRIPT_{StableHashHex(script)}",
                        "ScheduledTask",
                        fileName,
                        periodicDir,
                        script,
                        script,
                        targetType: "Script"));
                }
            }
            catch { }
        }

        return list;
    }

    public static List<(string Schedule, string Command)> ParseCronFileLines(IEnumerable<string> lines, bool hasUserColumn)
    {
        var results = new List<(string, string)>();
        foreach (string raw in lines)
        {
            string line = raw.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            // Skip environment variable assignments like SHELL=/bin/sh
            if (CronEnvAssignRegex().IsMatch(line)) continue;

            if (line.StartsWith('@'))
            {
                // @reboot [user] command...
                int expectedTokens = hasUserColumn ? 3 : 2;
                string[] parts = line.Split([' ', '\t'], expectedTokens, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == expectedTokens)
                {
                    results.Add((parts[0], parts[^1].Trim()));
                }
            }
            else
            {
                // min hour dom mon dow [user] command...
                int expectedTokens = hasUserColumn ? 7 : 6;
                string[] parts = line.Split([' ', '\t'], expectedTokens, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == expectedTokens)
                {
                    string sched = string.Join(' ', parts[..5]);
                    results.Add((sched, parts[^1].Trim()));
                }
            }
        }
        return results;
    }

    private static List<Win32PersistenceApi.PersistenceItem> GetSystemdUnitEntries(bool includeSystem)
    {
        var list = new List<Win32PersistenceApi.PersistenceItem>();
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string xdgConfig = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } cfg
            ? cfg.Trim()
            : Path.Combine(home, ".config");

        var unitDirs = new List<string>
        {
            "/etc/systemd/system",
            Path.Combine(xdgConfig, "systemd", "user")
        };

        if (includeSystem)
        {
            unitDirs.Add("/usr/lib/systemd/system");
            unitDirs.Add("/lib/systemd/system");
        }

        var seenUnitNames = new HashSet<string>(StringComparer.Ordinal);

        foreach (string dir in unitDirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (string file in Directory.EnumerateFiles(dir, "*.service"))
                {
                    string unitName = Path.GetFileName(file);
                    if (!seenUnitNames.Add($"{dir}/{unitName}")) continue;
                    try
                    {
                        var parsed = ParseSystemdServiceFile(File.ReadLines(file));
                        if (parsed == null) continue;

                        string target = LinuxSignatureApi.ExtractExecutablePath(parsed.Value.ExecStart);
                        list.Add(BuildLinuxVerifiedItem(
                            $"SVC_{StableHashHex(file)}",
                            "DllExtension",
                            $"Service: {unitName}",
                            file,
                            parsed.Value.ExecStart,
                            target,
                            targetType: "Executable",
                            extraNote: parsed.Value.Description));
                    }
                    catch { }
                }

                foreach (string timerFile in Directory.EnumerateFiles(dir, "*.timer"))
                {
                    string timerName = Path.GetFileName(timerFile);
                    list.Add(BuildLinuxVerifiedItem(
                        $"TIMER_{StableHashHex(timerFile)}",
                        "ScheduledTask",
                        timerName,
                        timerFile,
                        timerFile,
                        timerFile,
                        targetType: "Script",
                        extraNote: "systemd scheduled timer unit"));
                }
            }
            catch { }
        }

        return list;
    }

    public static (string ExecStart, string? Description)? ParseSystemdServiceFile(IEnumerable<string> lines)
    {
        string? execStart = null;
        string? description = null;
        string section = string.Empty;

        foreach (string raw in lines)
        {
            string line = raw.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#') || line.StartsWith(';')) continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim();
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            string key = line[..eq].Trim();
            string val = line[(eq + 1)..].Trim();

            if (section.Equals("Unit", StringComparison.OrdinalIgnoreCase) &&
                key.Equals("Description", StringComparison.OrdinalIgnoreCase))
            {
                description = val;
            }
            else if (section.Equals("Service", StringComparison.OrdinalIgnoreCase) &&
                     key.Equals("ExecStart", StringComparison.OrdinalIgnoreCase) &&
                     !string.IsNullOrWhiteSpace(val))
            {
                execStart = val;
            }
        }

        return string.IsNullOrWhiteSpace(execStart) ? null : (execStart, description);
    }

    private static List<Win32PersistenceApi.PersistenceItem> GetLdPreloadEntries()
    {
        var list = new List<Win32PersistenceApi.PersistenceItem>();
        const string preloadPath = "/etc/ld.so.preload";
        if (!File.Exists(preloadPath)) return list;

        try
        {
            foreach (string raw in File.ReadLines(preloadPath))
            {
                string libPath = raw.Split('#')[0].Trim();
                if (string.IsNullOrWhiteSpace(libPath)) continue;

                list.Add(BuildLinuxVerifiedItem(
                    $"LDPRELOAD_{StableHashHex(libPath)}",
                    "DllExtension",
                    $"LD_PRELOAD: {Path.GetFileName(libPath)}",
                    preloadPath,
                    libPath,
                    libPath,
                    targetType: "DLL",
                    extraNote: "HIGH RISK: /etc/ld.so.preload injects shared object into every dynamically linked Linux process."));
            }
        }
        catch { }

        return list;
    }

    private static List<Win32PersistenceApi.PersistenceItem> GetUdevAndSshEntries()
    {
        var list = new List<Win32PersistenceApi.PersistenceItem>();

        // 1. Custom udev RUN+= persistence rules
        if (Directory.Exists("/etc/udev/rules.d"))
        {
            try
            {
                foreach (string ruleFile in Directory.EnumerateFiles("/etc/udev/rules.d", "*.rules"))
                {
                    try
                    {
                        int lineNum = 0;
                        foreach (string raw in File.ReadLines(ruleFile))
                        {
                            lineNum++;
                            string line = raw.Trim();
                            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
                            var m = UdevRunRegex().Match(line);
                            if (!m.Success) continue;

                            string cmd = m.Groups[1].Value.Trim();
                            string target = LinuxSignatureApi.ExtractExecutablePath(cmd);
                            list.Add(BuildLinuxVerifiedItem(
                                $"UDEV_{StableHashHex($"{ruleFile}:{lineNum}")}",
                                "Registry",
                                $"udev: {Path.GetFileName(ruleFile)} (L{lineNum})",
                                ruleFile,
                                cmd,
                                target,
                                targetType: "Script",
                                extraNote: "udev hardware event RUN+= trigger"));
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // 2. SSH authorized_keys persistence entries
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var sshFiles = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(home))
            sshFiles.Add(Path.Combine(home, ".ssh", "authorized_keys"));
        sshFiles.Add("/root/.ssh/authorized_keys");

        foreach (string authKeys in sshFiles)
        {
            if (!File.Exists(authKeys)) continue;
            try
            {
                int keyIdx = 0;
                foreach (string raw in File.ReadLines(authKeys))
                {
                    string line = raw.Trim();
                    if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
                    keyIdx++;

                    string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    string comment = parts.Length >= 3 ? parts[^1] : $"SSH Key #{keyIdx}";
                    string preview = line.Length > 96 ? line[..96] + "..." : line;

                    list.Add(new Win32PersistenceApi.PersistenceItem
                    {
                        Id = $"SSHKEY_{StableHashHex($"{authKeys}#{keyIdx}")}",
                        Category = "Registry",
                        Name = $"SSH Key: {comment}",
                        Location = authKeys,
                        Command = preview,
                        TargetPath = authKeys,
                        FileExists = true,
                        Sha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(line))).ToLowerInvariant(),
                        Signer = "Authorized SSH Key",
                        SignatureStatus = "Verified_ThirdParty",
                        TargetType = "Script",
                        VerificationNotes = "SSH public key grants remote shell login; verify ownership."
                    });
                }
            }
            catch { }
        }

        return list;
    }

    private static Win32PersistenceApi.PersistenceItem BuildLinuxVerifiedItem(
        string id,
        string category,
        string name,
        string location,
        string command,
        string targetPath,
        string targetType = "Executable",
        bool isEnabled = true,
        string? extraNote = null)
    {
        var sig = LinuxSignatureApi.VerifyFile(targetPath);
        return new Win32PersistenceApi.PersistenceItem
        {
            Id = id,
            Category = category,
            Name = name,
            Location = location,
            Command = command,
            TargetPath = targetPath,
            FileExists = sig.FileExists,
            Sha256 = sig.Sha256,
            Signer = sig.Signer,
            SignatureStatus = sig.Status,
            IsEnabled = isEnabled,
            TargetType = targetType,
            VerificationNotes = extraNote ?? string.Empty
        };
    }

    public static bool DeletePersistenceEntry(Win32PersistenceApi.DeletePersistenceRequest req, out string error)
    {
        error = string.Empty;
        if (IsProtectedLinuxEntry(req.Name))
        {
            error = $"Refused: '{req.Name}' is a protected core Linux service/persistence entry and is safety-locked.";
            return false;
        }

        string location = (req.Location ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(location) || location.Contains("..", StringComparison.Ordinal))
        {
            error = "Invalid persistence location or disallowed path traversal.";
            return false;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(location);
        }
        catch (Exception ex)
        {
            error = $"Invalid persistence path: {ex.Message}";
            return false;
        }

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string xdgConfig = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } cfg
            ? cfg.Trim()
            : Path.Combine(home, ".config");

        // Special case: removing a single library line from /etc/ld.so.preload
        if (fullPath.Equals("/etc/ld.so.preload", StringComparison.Ordinal))
        {
            if (string.IsNullOrWhiteSpace(req.TargetPath))
            {
                error = "Target shared library path is required to remove an /etc/ld.so.preload entry.";
                return false;
            }
            try
            {
                var remaining = File.ReadAllLines(fullPath)
                    .Where(l => !l.Trim().Equals(req.TargetPath.Trim(), StringComparison.Ordinal))
                    .ToArray();
                File.WriteAllLines(fullPath, remaining);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        // Strict allowlist of removable Linux persistence roots
        string[] allowedRoots =
        [
            Path.Combine(xdgConfig, "autostart"),
            "/etc/xdg/autostart",
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/etc/systemd/system",
            Path.Combine(xdgConfig, "systemd", "user"),
            "/etc/udev/rules.d"
        ];

        bool inAllowedRoot = allowedRoots.Any(root =>
            !string.IsNullOrWhiteSpace(root) &&
            fullPath.StartsWith(Path.GetFullPath(root).TrimEnd('/') + "/", StringComparison.Ordinal));

        if (!inAllowedRoot)
        {
            error = $"Refused: Location '{fullPath}' is outside SysGuard's Linux persistence remediation allowlist.";
            return false;
        }

        // If deleting a systemd unit, stop & disable it first via systemctl
        if (fullPath.EndsWith(".service", StringComparison.Ordinal) || fullPath.EndsWith(".timer", StringComparison.Ordinal))
        {
            string unitName = Path.GetFileName(fullPath);
            if (IsProtectedLinuxEntry(unitName))
            {
                error = $"Refused: Core Linux systemd unit '{unitName}' is safety-locked.";
                return false;
            }

            bool isUserUnit = fullPath.StartsWith(Path.GetFullPath(Path.Combine(xdgConfig, "systemd", "user")), StringComparison.Ordinal);
            TryDisableSystemdUnit(unitName, isUserUnit);
        }

        try
        {
            if (File.Exists(fullPath))
            {
                File.Delete(fullPath);
                return true;
            }

            error = $"Persistence file '{fullPath}' not found.";
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static void TryDisableSystemdUnit(string unitName, bool isUserUnit)
    {
        try
        {
            string? systemctl = LinuxNetworkApi.FindExecutable("systemctl", "/usr/bin/systemctl", "/bin/systemctl");
            if (systemctl == null) return;

            var psi = new ProcessStartInfo
            {
                FileName = systemctl,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            if (isUserUnit) psi.ArgumentList.Add("--user");
            psi.ArgumentList.Add("disable");
            psi.ArgumentList.Add("--now");
            psi.ArgumentList.Add(unitName);

            using var proc = Process.Start(psi);
            proc?.WaitForExit(4000);
        }
        catch { }
    }

    private static string StableHashHex(string input)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input)))[..12].ToLowerInvariant();
    }

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]*\s*=")]
    private static partial Regex CronEnvAssignRegex();

    [GeneratedRegex(@"RUN\+=\s*""([^""]+)""", RegexOptions.IgnoreCase)]
    private static partial Regex UdevRunRegex();
}
