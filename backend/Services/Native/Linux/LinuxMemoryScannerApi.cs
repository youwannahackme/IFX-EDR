using System.Diagnostics;
using System.Globalization;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux virtual-memory &amp; anti-spyware inspector:
/// - Parses /proc/&lt;pid&gt;/maps + /proc/&lt;pid&gt;/mem to detect fileless memfd ELF execution,
///   unbacked anonymous ELF headers (process hollowing), deleted-binary mappings,
///   anonymous RWX shellcode in non-JIT processes, and runtime-writable image stomping.
/// - Inspects /proc/&lt;pid&gt;/fd for unauthorized /dev/input/event* keylogger handles
///   and volatile /tmp / /dev/shm RAT execution.
/// </summary>
public static class LinuxMemoryScannerApi
{
    public record ProcMapRegion(
        ulong StartAddress,
        ulong EndAddress,
        string Permissions,
        string PathName)
    {
        public long SizeBytes => EndAddress > StartAddress ? (long)(EndAddress - StartAddress) : 0;
        public bool IsExecutable => Permissions.Length >= 3 && Permissions[2] == 'x';
        public bool IsWritable => Permissions.Length >= 2 && Permissions[1] == 'w';
        public bool IsRwx => IsExecutable && IsWritable;
        public bool IsAnonymous => string.IsNullOrWhiteSpace(PathName) || PathName.StartsWith("[anon", StringComparison.Ordinal);
        public bool IsMemfd => PathName.StartsWith("/memfd:", StringComparison.Ordinal) || PathName.StartsWith("memfd:", StringComparison.Ordinal);
        public bool IsDeletedFile => PathName.EndsWith(" (deleted)", StringComparison.Ordinal) && !IsMemfd;
        public bool IsSpecialKernelMapping => PathName is "[vdso]" or "[vsyscall]" or "[vvar]" or "[heap]" or "[stack]";
    }

    private static readonly HashSet<string> KnownLinuxJitLibraries = new(StringComparer.OrdinalIgnoreCase)
    {
        "libcoreclr.so", "libclrjit.so", "libv8.so", "libnode.so", "libcef.so", "libjvm.so",
        "libxul.so", "libmozjs", "libqt5core.so", "libqt6core.so", "libqt5qml.so", "libqt6qml.so",
        "libqt5webenginecore.so", "libqt6webenginecore.so", "libjavascriptcoregtk", "libwebkit2gtk",
        "libluajit", "libwasmtime", "libmono"
    };

    private static readonly HashSet<string> LegitimateInputEventProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "xorg", "xwayland", "systemd-logind", "systemd-udevd", "gnome-shell", "mutter",
        "kwin_wayland", "kwin_x11", "plasmashell", "sway", "hyprland", "wayfire", "weston",
        "labwc", "river", "i3", "bspwm", "openbox", "xfwm4", "sddm", "gdm", "gdm3", "lightdm",
        "acpid", "upowerd", "logid", "input-remapper", "keyd", "ydotoold", "barrier", "synergy"
    };

    public static bool HasValidElfMagic(ReadOnlySpan<byte> buffer)
    {
        return buffer.Length >= 4 &&
               buffer[0] == 0x7F &&
               buffer[1] == (byte)'E' &&
               buffer[2] == (byte)'L' &&
               buffer[3] == (byte)'F';
    }

    public static bool TryParseProcMapLine(string line, out ProcMapRegion? region)
    {
        region = null;
        if (string.IsNullOrWhiteSpace(line)) return false;

        // Format: start-end perms offset dev inode [pathname]
        string[] parts = line.Split(' ', 6, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 5) return false;

        int dash = parts[0].IndexOf('-');
        if (dash <= 0 || dash >= parts[0].Length - 1) return false;

        if (!ulong.TryParse(parts[0][..dash], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong start))
            return false;
        if (!ulong.TryParse(parts[0][(dash + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong end))
            return false;

        string perms = parts[1];
        string pathName = parts.Length >= 6 ? parts[5].Trim() : string.Empty;
        region = new ProcMapRegion(start, end, perms, pathName);
        return true;
    }

    public static bool IsKnownLinuxJitLibraryPath(string pathName)
    {
        if (string.IsNullOrWhiteSpace(pathName)) return false;
        string file = Path.GetFileName(pathName);
        foreach (string lib in KnownLinuxJitLibraries)
        {
            if (file.StartsWith(lib, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return file.StartsWith("libpython3", StringComparison.OrdinalIgnoreCase) ||
               file.EndsWith(".node", StringComparison.OrdinalIgnoreCase);
    }

    public static List<Win32MemoryScannerApi.MemoryThreatRecord> ScanProcessMemory(int pid, string processName)
    {
        if (pid <= 1 || pid == Environment.ProcessId)
            return new List<Win32MemoryScannerApi.MemoryThreatRecord>();

        string mapsPath = $"/proc/{pid}/maps";
        if (!File.Exists(mapsPath))
            return new List<Win32MemoryScannerApi.MemoryThreatRecord>();

        try
        {
            string[] lines = File.ReadAllLines(mapsPath);
            string exePath = LinuxProcessApi.GetProcessExecutablePath(pid);

            return AnalyzeProcMapsLines(
                pid,
                processName,
                exePath,
                lines,
                readMemoryHeader: addr => TryReadProcessMemHeader(pid, addr));
        }
        catch
        {
            return new List<Win32MemoryScannerApi.MemoryThreatRecord>();
        }
    }

    /// <summary>
    /// Pure analysis engine over /proc/&lt;pid&gt;/maps lines (unit-testable on Windows and Linux).
    /// </summary>
    public static List<Win32MemoryScannerApi.MemoryThreatRecord> AnalyzeProcMapsLines(
        int pid,
        string processName,
        string exePath,
        IEnumerable<string> mapLines,
        Func<ulong, byte[]?>? readMemoryHeader = null)
    {
        var threats = new List<Win32MemoryScannerApi.MemoryThreatRecord>();
        var regions = new List<ProcMapRegion>();
        bool hasJitRuntimeLoaded = false;

        foreach (string line in mapLines)
        {
            if (!TryParseProcMapLine(line, out var region) || region == null) continue;
            regions.Add(region);

            if (!hasJitRuntimeLoaded && IsKnownLinuxJitLibraryPath(region.PathName))
            {
                hasJitRuntimeLoaded = true;
            }
        }

        int anonRwxCount = 0;
        long anonRwxBytes = 0;
        ulong firstAnonRwxAddr = 0;

        int imageRwxCount = 0;
        long imageRwxBytes = 0;
        ulong firstImageRwxAddr = 0;
        string firstImageRwxModule = string.Empty;

        foreach (var r in regions)
        {
            if (!r.IsExecutable || r.IsSpecialKernelMapping) continue;

            if (r.IsMemfd)
            {
                threats.Add(new Win32MemoryScannerApi.MemoryThreatRecord
                {
                    Pid = pid,
                    ProcessName = processName,
                    ExecutablePath = exePath,
                    ThreatType = "PROCESS_HOLLOWING",
                    BaseAddress = $"0x{r.StartAddress:X16}",
                    RegionSizeBytes = r.SizeBytes,
                    Protection = r.Permissions,
                    Details = $"Heuristic: Fileless executable mapping via '{r.PathName}' at 0x{r.StartAddress:X16} (memfd_create execution). Requires operator inspection.",
                    Severity = "Critical"
                });
                continue;
            }

            if (r.IsDeletedFile)
            {
                // Ignore harmless deleted cache/font files if not executable; here r.IsExecutable is guaranteed true
                threats.Add(new Win32MemoryScannerApi.MemoryThreatRecord
                {
                    Pid = pid,
                    ProcessName = processName,
                    ExecutablePath = exePath,
                    ThreatType = "MAPPED_UNBACKED_PE",
                    BaseAddress = $"0x{r.StartAddress:X16}",
                    RegionSizeBytes = r.SizeBytes,
                    Protection = r.Permissions,
                    Details = $"Heuristic: Executable mapping backed by unlinked/deleted binary '{r.PathName}' at 0x{r.StartAddress:X16}. May indicate self-deleting malware or in-flight package upgrade.",
                    Severity = "Warning"
                });
                continue;
            }

            if (r.IsAnonymous)
            {
                byte[]? header = readMemoryHeader?.Invoke(r.StartAddress);
                if (header != null && HasValidElfMagic(header))
                {
                    threats.Add(new Win32MemoryScannerApi.MemoryThreatRecord
                    {
                        Pid = pid,
                        ProcessName = processName,
                        ExecutablePath = exePath,
                        ThreatType = "PROCESS_HOLLOWING",
                        BaseAddress = $"0x{r.StartAddress:X16}",
                        RegionSizeBytes = r.SizeBytes,
                        Protection = r.Permissions,
                        Details = $"Heuristic: Unbacked ELF header ('\\x7fELF') detected in anonymous executable memory at 0x{r.StartAddress:X16}. Requires operator inspection.",
                        Severity = "Critical"
                    });
                }
                else if (r.IsRwx)
                {
                    anonRwxCount++;
                    anonRwxBytes += r.SizeBytes;
                    if (firstAnonRwxAddr == 0) firstAnonRwxAddr = r.StartAddress;
                }
            }
            else if (r.IsRwx && !IsKnownLinuxJitLibraryPath(r.PathName))
            {
                imageRwxCount++;
                imageRwxBytes += r.SizeBytes;
                if (firstImageRwxAddr == 0)
                {
                    firstImageRwxAddr = r.StartAddress;
                    firstImageRwxModule = Path.GetFileName(r.PathName);
                }
            }
        }

        bool isSuspiciousPath = Win32MemoryScannerApi.IsSuspiciousStagingPath(exePath);
        bool isLegitJit = (Win32MemoryScannerApi.IsKnownJitProcessName(processName) && !isSuspiciousPath) ||
                          (hasJitRuntimeLoaded && !isSuspiciousPath);

        if (anonRwxCount > 0 && !isLegitJit)
        {
            threats.Add(new Win32MemoryScannerApi.MemoryThreatRecord
            {
                Pid = pid,
                ProcessName = processName,
                ExecutablePath = exePath,
                ThreatType = "UNBACKED_RWX_MEMORY",
                BaseAddress = $"0x{firstAnonRwxAddr:X16}",
                RegionSizeBytes = anonRwxBytes,
                Protection = "rwxp",
                Details = $"Heuristic: {anonRwxCount} anonymous RWX memory region(s) totaling {Math.Max(1, anonRwxBytes / 1024)} KB in non-JIT Linux process. May indicate shellcode or packer — requires operator verification.",
                Severity = "Warning"
            });
        }

        if (imageRwxCount > 0 && !isLegitJit)
        {
            threats.Add(new Win32MemoryScannerApi.MemoryThreatRecord
            {
                Pid = pid,
                ProcessName = processName,
                ExecutablePath = exePath,
                ThreatType = "MODIFIED_IMAGE_RWX",
                BaseAddress = $"0x{firstImageRwxAddr:X16}",
                RegionSizeBytes = imageRwxBytes,
                Protection = "rwxp",
                Details = $"Heuristic: {imageRwxCount} file-backed RWX mapping(s) totaling {Math.Max(1, imageRwxBytes / 1024)} KB in '{firstImageRwxModule}' (possible module stomping).",
                Severity = "Warning"
            });
        }

        return threats;
    }

    private static byte[]? TryReadProcessMemHeader(int pid, ulong startAddress)
    {
        try
        {
            string memPath = $"/proc/{pid}/mem";
            if (!File.Exists(memPath)) return null;
            using var fs = new FileStream(memPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            fs.Seek((long)startAddress, SeekOrigin.Begin);
            byte[] buf = new byte[16];
            int read = fs.Read(buf, 0, buf.Length);
            return read >= 4 ? buf : null;
        }
        catch
        {
            return null;
        }
    }

    public static List<Win32MemoryScannerApi.MemoryThreatRecord> ScanAllProcessesMemory()
    {
        var allThreats = new List<Win32MemoryScannerApi.MemoryThreatRecord>();
        var processes = Process.GetProcesses();
        foreach (var p in processes)
        {
            try
            {
                int pid = p.Id;
                string name = p.ProcessName;
                if (pid <= 1) continue;
                var threats = ScanProcessMemory(pid, name);
                if (threats.Count > 0) allThreats.AddRange(threats);
            }
            catch { }
            finally
            {
                p.Dispose();
            }
        }
        return allThreats;
    }

    /// <summary>
    /// Linux keylogger heuristic: inspects /proc/&lt;pid&gt;/fd symlinks for unexpected processes
    /// holding open handles to /dev/input/event* evdev character devices.
    /// </summary>
    public static List<Win32HookApi.SpywareSuspicion> ScanInputEventKeyloggers(Dictionary<int, string> pidToNameMap)
    {
        var suspects = new List<Win32HookApi.SpywareSuspicion>();

        foreach (var (pid, name) in pidToNameMap)
        {
            if (pid <= 1 || pid == Environment.ProcessId) continue;
            if (LegitimateInputEventProcesses.Contains(name)) continue;

            string fdDir = $"/proc/{pid}/fd";
            try
            {
                if (!Directory.Exists(fdDir)) continue;
                foreach (string fdPath in Directory.EnumerateFileSystemEntries(fdDir))
                {
                    try
                    {
                        string? linkTarget = new FileInfo(fdPath).LinkTarget;
                        if (!string.IsNullOrEmpty(linkTarget) &&
                            linkTarget.StartsWith("/dev/input/event", StringComparison.Ordinal))
                        {
                            string exePath = LinuxProcessApi.GetProcessExecutablePath(pid);
                            if (Win32TrustedBaseline.IsCriticalLinuxProcess(name, exePath)) break;

                            suspects.Add(new Win32HookApi.SpywareSuspicion
                            {
                                Pid = pid,
                                ProcessName = name,
                                ExecutablePath = exePath,
                                ThreatType = "KEYLOGGER_SUSPECT",
                                Details = $"Heuristic: Non-display process '{name}' holds open evdev input handle '{linkTarget}' (potential Linux keylogger).",
                                Severity = "Warning",
                                DetectedAt = DateTime.UtcNow
                            });
                            break;
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        return suspects;
    }
}
