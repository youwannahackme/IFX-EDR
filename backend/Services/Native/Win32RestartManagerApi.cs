using System.Runtime.InteropServices;
using System.Text;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

/// <summary>
/// Centralized Win32 Restart Manager API (rstrtmgr.dll) wrapper.
/// Enumerates ALL processes currently holding an open handle to a file (with ERROR_MORE_DATA retry).
///
/// Known OS limitation: Restart Manager only sees processes holding an OPEN handle at query time.
/// Short-lived ephemeral handles (opened, read/encrypted, and closed in &lt;5ms before FSW callbacks run)
/// will return an empty list; callers must treat empty attribution as UNKNOWN and fail closed.
/// </summary>
public static class Win32RestartManagerApi
{
    public record LockingProcessInfo(int Pid, string AppName, DateTime? StartTimeUtc);

    public static List<LockingProcessInfo> FindAllProcessesLockingFile(string path)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxRestartManagerApi.FindAllProcessesLockingFile(path);
        }

        var results = new List<LockingProcessInfo>();
        if (!OperatingSystem.IsWindows()) return results;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return results;

        try
        {
            var sessionKey = new StringBuilder(64);
            int res = RmStartSession(out uint sessionHandle, 0, sessionKey);
            if (res != 0) return results;

            try
            {
                string[] resources = [path];
                res = RmRegisterResources(sessionHandle, (uint)resources.Length, resources, 0, null, 0, null);
                if (res != 0) return results;

                uint procInfoNeeded = 0;
                uint procInfo = 0;
                RM_PROCESS_INFO[] processInfo = Array.Empty<RM_PROCESS_INFO>();

                // Retry up to 3 times on ERROR_MORE_DATA (234) if new handles open concurrently
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    res = RmGetList(sessionHandle, out procInfoNeeded, ref procInfo, processInfo, out _);
                    if (res == 234 && procInfoNeeded > 0)
                    {
                        processInfo = new RM_PROCESS_INFO[procInfoNeeded];
                        procInfo = procInfoNeeded;
                        continue;
                    }
                    break;
                }

                if (res == 0 && procInfo > 0)
                {
                    for (int i = 0; i < procInfo; i++)
                    {
                        var info = processInfo[i];
                        DateTime? startUtc = null;
                        try
                        {
                            long ft = ((long)info.Process.ProcessStartTime.dwHighDateTime << 32) |
                                      (uint)info.Process.ProcessStartTime.dwLowDateTime;
                            if (ft > 0) startUtc = DateTime.FromFileTimeUtc(ft);
                        }
                        catch { }

                        results.Add(new LockingProcessInfo(info.Process.dwProcessId, info.strAppName ?? string.Empty, startUtc));
                    }
                }
            }
            finally
            {
                RmEndSession(sessionHandle);
            }
        }
        catch { }

        return results;
    }

    /// <summary>
    /// Selects a single trustworthy non-system, non-self locking PID when uniquely identifiable.
    /// Skips benign Windows indexers/scanners (SearchIndexer, MsMpEng, Explorer) and SysGuard itself
    /// rather than blindly returning index 0. Returns 0 (UNKNOWN) if no unambiguous third-party PID exists.
    /// </summary>
    public static int FindProcessLockingFile(string path)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxRestartManagerApi.FindProcessLockingFile(path);
        }

        var holders = FindAllProcessesLockingFile(path);
        var candidates = new List<int>();

        foreach (var h in holders)
        {
            if (h.Pid <= 4 || h.Pid == Environment.ProcessId) continue;
            string app = h.AppName ?? string.Empty;
            if (app.Contains("SearchIndexer", StringComparison.OrdinalIgnoreCase) ||
                app.Contains("Windows Defender", StringComparison.OrdinalIgnoreCase) ||
                app.Contains("MsMpEng", StringComparison.OrdinalIgnoreCase) ||
                app.Equals("Windows Explorer", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (!candidates.Contains(h.Pid))
            {
                candidates.Add(h.Pid);
            }
        }

        // Fail closed on ambiguous multi-holder attribution (only return PID when unambiguously single candidate)
        return candidates.Count == 1 ? candidates[0] : 0;
    }

    #region Win32 Restart Manager Interop
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[] rgsFileNames, uint nApplications, [In] RM_UNIQUE_PROCESS[]? rgApplications, uint nServices, string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmGetList(uint pSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo, [In, Out] RM_PROCESS_INFO[] rgAffectedApps, out uint lpdwRebootReasons);

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }
    #endregion
}
