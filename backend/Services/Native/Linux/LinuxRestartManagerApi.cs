using System.Globalization;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux file-holder attribution counterpart to Win32 Restart Manager (rstrtmgr.dll).
/// Enumerates /proc/&lt;pid&gt;/fd symlinks across running processes to identify processes holding
/// an open file descriptor to a target canary or credential store path.
/// </summary>
public static class LinuxRestartManagerApi
{
    private static readonly HashSet<string> BenignLinuxIndexers = new(StringComparer.OrdinalIgnoreCase)
    {
        "tracker-miner-fs", "tracker-miner-f", "tracker-extract", "localsearch",
        "baloo_file", "baloo_file_extr", "updatedb", "mlocate", "plocate", "clamd", "freshclam"
    };

    public static List<Win32RestartManagerApi.LockingProcessInfo> FindAllProcessesLockingFile(string path)
    {
        var results = new List<Win32RestartManagerApi.LockingProcessInfo>();
        if (string.IsNullOrWhiteSpace(path)) return results;

        string targetFull;
        try
        {
            targetFull = Path.GetFullPath(path);
        }
        catch
        {
            return results;
        }

        try
        {
            foreach (string procDir in Directory.EnumerateDirectories("/proc"))
            {
                string pidStr = Path.GetFileName(procDir);
                if (!int.TryParse(pidStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
                    continue;
                if (pid <= 1) continue;

                string fdDir = Path.Combine(procDir, "fd");
                try
                {
                    if (!Directory.Exists(fdDir)) continue;
                    foreach (string fdPath in Directory.EnumerateFileSystemEntries(fdDir))
                    {
                        try
                        {
                            string? linkTarget = new FileInfo(fdPath).LinkTarget;
                            if (string.IsNullOrEmpty(linkTarget)) continue;

                            // Handle both exact match and unlinked (" (deleted)") open handles
                            string cleanTarget = linkTarget.EndsWith(" (deleted)", StringComparison.Ordinal)
                                ? linkTarget[..^" (deleted)".Length]
                                : linkTarget;

                            if (cleanTarget.Equals(targetFull, StringComparison.Ordinal))
                            {
                                string commPath = Path.Combine(procDir, "comm");
                                string appName = File.Exists(commPath) ? File.ReadAllText(commPath).Trim() : $"PID-{pid}";
                                DateTime? startUtc = LinuxProcessApi.GetProcessCreationTimeUtc(pid);
                                results.Add(new Win32RestartManagerApi.LockingProcessInfo(pid, appName, startUtc));
                                break;
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }
        catch { }

        return results;
    }

    public static int FindProcessLockingFile(string path)
    {
        var holders = FindAllProcessesLockingFile(path);
        var candidates = new List<int>();

        foreach (var h in holders)
        {
            if (h.Pid <= 1 || h.Pid == Environment.ProcessId) continue;
            if (BenignLinuxIndexers.Contains(h.AppName ?? string.Empty)) continue;
            if (!candidates.Contains(h.Pid))
            {
                candidates.Add(h.Pid);
            }
        }

        return candidates.Count == 1 ? candidates[0] : 0;
    }
}
