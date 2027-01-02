using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux /proc and POSIX signal implementation for process telemetry and control.
/// </summary>
public static class LinuxProcessApi
{
    private const int SIGKILL = 9;
    private const int SIGCONT = 18;
    private const int SIGSTOP = 19;
    private const int _SC_CLK_TCK = 2;

    private static long _cachedBootTimeUnix = -1;
    private static long _cachedClockTicksPerSecond = -1;

    [DllImport("libc", EntryPoint = "kill", SetLastError = true)]
    private static extern int NativeKill(int pid, int sig);

    [DllImport("libc", EntryPoint = "sysconf")]
    private static extern long NativeSysconf(int name);

    public static bool IsProcessElevated(int pid, out string elevationTypeStr)
    {
        elevationTypeStr = "Standard";
        if (pid <= 1)
        {
            elevationTypeStr = "System";
            return false;
        }

        try
        {
            string statusPath = $"/proc/{pid}/status";
            if (!File.Exists(statusPath)) return false;

            return ParseProcessElevationFromStatus(File.ReadLines(statusPath), out elevationTypeStr);
        }
        catch (UnauthorizedAccessException)
        {
            elevationTypeStr = "Protected (Restricted)";
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Pure parser for /proc/&lt;pid&gt;/status Uid and CapEff lines.
    /// </summary>
    public static bool ParseProcessElevationFromStatus(IEnumerable<string> statusLines, out string elevationTypeStr)
    {
        elevationTypeStr = "Standard";
        uint effectiveUid = uint.MaxValue;
        ulong capEff = 0;

        foreach (string line in statusLines)
        {
            if (line.StartsWith("Uid:", StringComparison.Ordinal))
            {
                // Format: Uid:\treal\teffective\tsaved\tfs
                string[] cols = line["Uid:".Length..].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length >= 2 && uint.TryParse(cols[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out uint euid))
                {
                    effectiveUid = euid;
                }
            }
            else if (line.StartsWith("CapEff:", StringComparison.Ordinal))
            {
                string hex = line["CapEff:".Length..].Trim();
                ulong.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out capEff);
            }
        }

        if (effectiveUid == 0)
        {
            elevationTypeStr = "FullAdmin";
            return true;
        }

        // Check high-impact Linux capabilities on non-root processes (CAP_SYS_ADMIN=21, CAP_SYS_PTRACE=19, CAP_NET_ADMIN=12, CAP_DAC_OVERRIDE=1, CAP_SETUID=7)
        const ulong privilegedCapMask = (1UL << 1) | (1UL << 7) | (1UL << 12) | (1UL << 19) | (1UL << 21);
        if ((capEff & privilegedCapMask) != 0)
        {
            elevationTypeStr = "ElevatedCap";
            return true;
        }

        return false;
    }

    public static string GetProcessExecutablePath(int pid)
    {
        if (pid <= 1) return "System";

        try
        {
            string exeLink = $"/proc/{pid}/exe";
            var target = File.ResolveLinkTarget(exeLink, returnFinalTarget: false);
            if (target != null && !string.IsNullOrWhiteSpace(target.FullName))
            {
                string resolved = target.FullName;
                if (resolved.EndsWith(" (deleted)", StringComparison.Ordinal))
                {
                    resolved = resolved[..^" (deleted)".Length];
                }
                return resolved;
            }
        }
        catch { }

        try
        {
            string commPath = $"/proc/{pid}/comm";
            if (File.Exists(commPath))
            {
                return File.ReadAllText(commPath).Trim();
            }
        }
        catch { }

        try
        {
            using var p = Process.GetProcessById(pid);
            return p.MainModule?.FileName ?? p.ProcessName;
        }
        catch
        {
            return string.Empty;
        }
    }

    public static string GetProcessCommandLine(int pid)
    {
        if (pid <= 1) return string.Empty;

        try
        {
            string cmdPath = $"/proc/{pid}/cmdline";
            if (!File.Exists(cmdPath)) return string.Empty;

            byte[] raw = File.ReadAllBytes(cmdPath);
            return ParseProcCmdlineBytes(raw);
        }
        catch
        {
            return string.Empty;
        }
    }

    public static string ParseProcCmdlineBytes(byte[] raw)
    {
        if (raw == null || raw.Length == 0) return string.Empty;

        var parts = new List<string>();
        int start = 0;
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] == 0)
            {
                if (i > start)
                {
                    parts.Add(Encoding.UTF8.GetString(raw, start, i - start));
                }
                start = i + 1;
            }
        }

        if (start < raw.Length)
        {
            parts.Add(Encoding.UTF8.GetString(raw, start, raw.Length - start));
        }

        return string.Join(' ', parts);
    }

    /// <summary>
    /// Pure parser for /proc/&lt;pid&gt;/stat. Handles comm names containing spaces or parentheses
    /// by anchoring on the LAST ')' character.
    /// </summary>
    public static bool TryParseProcStat(string statContent, out int ppid, out long startTimeTicks)
    {
        ppid = 0;
        startTimeTicks = 0;
        if (string.IsNullOrWhiteSpace(statContent)) return false;

        int lastCloseParen = statContent.LastIndexOf(')');
        if (lastCloseParen < 0 || lastCloseParen + 2 >= statContent.Length) return false;

        string remainder = statContent[(lastCloseParen + 2)..];
        string[] fields = remainder.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        // After ')': index 0 = state (field 3), index 1 = ppid (field 4), ..., index 19 = starttime (field 22)
        if (fields.Length < 20) return false;

        if (!int.TryParse(fields[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out ppid))
            return false;

        long.TryParse(fields[19], NumberStyles.Integer, CultureInfo.InvariantCulture, out startTimeTicks);
        return true;
    }

    public static Dictionary<int, int> GetProcessParentMap()
    {
        var map = new Dictionary<int, int>();
        try
        {
            foreach (string dir in Directory.EnumerateDirectories("/proc"))
            {
                string name = Path.GetFileName(dir);
                if (!int.TryParse(name, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
                    continue;

                try
                {
                    string statPath = Path.Combine(dir, "stat");
                    if (!File.Exists(statPath)) continue;
                    string stat = File.ReadAllText(statPath);
                    if (TryParseProcStat(stat, out int ppid, out _))
                    {
                        map[pid] = ppid;
                    }
                }
                catch { }
            }
        }
        catch { }

        return map;
    }

    public static DateTime? GetProcessCreationTimeUtc(int pid)
    {
        if (pid <= 1) return null;

        try
        {
            string statPath = $"/proc/{pid}/stat";
            if (!File.Exists(statPath)) return null;

            string stat = File.ReadAllText(statPath);
            if (!TryParseProcStat(stat, out _, out long startTicks) || startTicks <= 0)
                return null;

            long bootUnix = GetBootTimeUnixSeconds();
            long hz = GetClockTicksPerSecond();
            if (bootUnix <= 0 || hz <= 0) return null;

            double secondsSinceBoot = (double)startTicks / hz;
            return DateTimeOffset.FromUnixTimeSeconds(bootUnix).UtcDateTime.AddSeconds(secondsSinceBoot);
        }
        catch
        {
            return null;
        }
    }

    private static long GetBootTimeUnixSeconds()
    {
        if (_cachedBootTimeUnix > 0) return _cachedBootTimeUnix;

        try
        {
            foreach (string line in File.ReadLines("/proc/stat"))
            {
                if (line.StartsWith("btime ", StringComparison.Ordinal))
                {
                    string val = line["btime ".Length..].Trim();
                    if (long.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out long btime))
                    {
                        _cachedBootTimeUnix = btime;
                        return btime;
                    }
                }
            }
        }
        catch { }

        return 0;
    }

    private static long GetClockTicksPerSecond()
    {
        if (_cachedClockTicksPerSecond > 0) return _cachedClockTicksPerSecond;

        try
        {
            if (OperatingSystem.IsLinux())
            {
                long hz = NativeSysconf(_SC_CLK_TCK);
                if (hz > 0)
                {
                    _cachedClockTicksPerSecond = hz;
                    return hz;
                }
            }
        }
        catch { }

        _cachedClockTicksPerSecond = 100;
        return 100;
    }

    public static bool SuspendProcess(int pid)
    {
        if (pid <= 1) return false;
        try
        {
            return NativeKill(pid, SIGSTOP) == 0;
        }
        catch
        {
            return false;
        }
    }

    public static bool ResumeProcess(int pid)
    {
        if (pid <= 1) return false;
        try
        {
            return NativeKill(pid, SIGCONT) == 0;
        }
        catch
        {
            return false;
        }
    }

    public static bool KillProcess(int pid)
    {
        if (pid <= 1) return false;
        try
        {
            if (NativeKill(pid, SIGKILL) == 0)
            {
                return true;
            }
        }
        catch { }

        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill();
            return true;
        }
        catch
        {
            return false;
        }
    }
}
