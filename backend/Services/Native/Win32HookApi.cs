using System.Runtime.InteropServices;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

/// <summary>
/// User-mode spyware / RAT heuristic inspector.
///
/// EXPLICIT USER-MODE TELEMETRY LIMITATIONS:
/// 1. GetRegisteredRawInputDevices() in Win32 only enumerates Raw Input registrations owned by the
///    CALLING process itself (SysGuard.Backend) — NOT other processes on the system. System-wide
///    WH_KEYBOARD_LL / Raw Input keylogger enumeration is NOT possible in standard user-mode without
///    a kernel driver or covert global hooking (which SysGuard intentionally does NOT implement).
/// 2. Screen-capture detection does NOT inspect DXGI Desktop Duplication or GDI BitBlt calls in
///    other processes; it is strictly a heuristic matching known remote-admin tool names and
///    unrecognized executables running out of volatile Temp/Roaming folders.
/// </summary>
public static class Win32HookApi
{
    public const string KeyloggerDetectionLimitation =
        "LIMITED (NOT SUPPORTED IN USER-MODE): Windows GetRegisteredRawInputDevices() only inspects the calling process. System-wide WH_KEYBOARD_LL / Raw Input keylogger detection requires a kernel driver and is NOT active.";

    public const string ScreenCaptureDetectionLimitation =
        "HEURISTIC ONLY: Flags known remote-administration tools (RAT/RMM names) and unrecognized Temp/AppData executables; does NOT inspect live DXGI Desktop Duplication or GDI BitBlt calls.";

    public class SpywareSuspicion
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; } = string.Empty;
        public string ExecutablePath { get; set; } = string.Empty;
        public string ThreatType { get; set; } = string.Empty; // KNOWN_REMOTE_ADMIN_TOOL | SUSPICIOUS_TEMP_EXECUTION
        public string Details { get; set; } = string.Empty;
        public string Severity { get; set; } = "Warning";
        public DateTime DetectedAt { get; set; } = DateTime.UtcNow;
    }

    /// <summary>
    /// Honest stub: Windows user-mode APIs cannot enumerate external processes' Raw Input or
    /// WH_KEYBOARD_LL hooks without a kernel driver. Returns empty list rather than running a
    /// misleading self-process-only GetRegisteredRawInputDevices() call.
    /// </summary>
    public static List<SpywareSuspicion> ScanRawInputKeyloggers(Dictionary<int, string> pidToNameMap)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxMemoryScannerApi.ScanInputEventKeyloggers(pidToNameMap);
        }

        return new List<SpywareSuspicion>();
    }

    /// <summary>
    /// Heuristic process-name and volatile-path scan for known remote administration tools and
    /// unrecognized binaries executing from Temp/Roaming directories.
    /// Does NOT claim proof of active DXGI/BitBlt screen capture.
    /// </summary>
    public static List<SpywareSuspicion> ScanScreenCaptureProcesses(Dictionary<int, string> pidToNameMap)
    {
        var suspects = new List<SpywareSuspicion>();

        foreach (var (pid, name) in pidToNameMap)
        {
            if (PlatformPaths.IsSystemOrKernelPid(pid) || pid == Environment.ProcessId) continue;

            if (Win32TrustedBaseline.IsKnownRemoteTool(name))
            {
                string exePath = Win32ProcessApi.GetProcessExecutablePath(pid);
                suspects.Add(new SpywareSuspicion
                {
                    Pid = pid,
                    ProcessName = name,
                    ExecutablePath = exePath,
                    ThreatType = "KNOWN_REMOTE_ADMIN_TOOL",
                    Details = $"Heuristic: Known remote administration / desktop-sharing tool ('{name}') detected running. Verify authorized operator session.",
                    Severity = "Warning",
                    DetectedAt = DateTime.UtcNow
                });
            }
            else
            {
                string exePath = Win32ProcessApi.GetProcessExecutablePath(pid);
                bool isVolatileTemp = !string.IsNullOrEmpty(exePath) &&
                    (exePath.Contains("\\AppData\\Local\\Temp\\", StringComparison.OrdinalIgnoreCase) ||
                     exePath.Contains("\\AppData\\Roaming\\", StringComparison.OrdinalIgnoreCase) ||
                     exePath.StartsWith("/tmp/", StringComparison.Ordinal) ||
                     exePath.StartsWith("/var/tmp/", StringComparison.Ordinal) ||
                     exePath.StartsWith("/dev/shm/", StringComparison.Ordinal));

                if (isVolatileTemp)
                {
                    if (!Win32TrustedBaseline.IsSystemOrVendorProcess(name) &&
                        !exePath.Contains("\\Microsoft\\", StringComparison.OrdinalIgnoreCase) &&
                        !exePath.Contains("\\Programs\\", StringComparison.OrdinalIgnoreCase) &&
                        !exePath.Contains("\\Antigravity", StringComparison.OrdinalIgnoreCase))
                    {
                        suspects.Add(new SpywareSuspicion
                        {
                            Pid = pid,
                            ProcessName = name,
                            ExecutablePath = exePath,
                            ThreatType = "SUSPICIOUS_TEMP_EXECUTION",
                            Details = $"Heuristic: Unrecognized binary executing from volatile directory ('{exePath}'). Not proven screen capture; requires inspection.",
                            Severity = "Warning",
                            DetectedAt = DateTime.UtcNow
                        });
                    }
                }
            }
        }

        return suspects;
    }
}
