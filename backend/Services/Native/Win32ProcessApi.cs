using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static class Win32ProcessApi
{
    public const uint PROCESS_TERMINATE = 0x0001;
    public const uint PROCESS_SUSPEND_RESUME = 0x0800;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint TOKEN_QUERY = 0x0008;

    public const uint TH32CS_SNAPPROCESS = 0x00000002;

    public enum TOKEN_INFORMATION_CLASS
    {
        TokenUser = 1,
        TokenGroups,
        TokenPrivileges,
        TokenOwner,
        TokenPrimaryGroup,
        TokenDefaultDacl,
        TokenSource,
        TokenType,
        TokenImpersonationLevel,
        TokenStatistics,
        TokenRestrictedSids,
        TokenSessionId,
        TokenGroupsAndPrivileges,
        TokenSessionReference,
        TokenSandBoxInert,
        TokenAuditPolicy,
        TokenOrigin,
        TokenElevationType,
        TokenLinkedToken,
        TokenElevation,
        TokenHasRestrictions,
        TokenAccessInformation,
        TokenVirtualizationAllowed,
        TokenVirtualizationEnabled,
        TokenIntegrityLevel,
        TokenUIAccess,
        TokenMandatoryPolicy,
        TokenLogonSid,
        MaxTokenInfoClass
    }

    public enum TOKEN_ELEVATION_TYPE
    {
        TokenElevationTypeDefault = 1,
        TokenElevationTypeFull,
        TokenElevationTypeLimited
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_ELEVATION
    {
        public int TokenIsElevated;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    public struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint processAccess, bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetTokenInformation(
        IntPtr TokenHandle,
        TOKEN_INFORMATION_CLASS TokenInformationClass,
        IntPtr TokenInformation,
        uint TokenInformationLength,
        out uint ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, [Out] StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Process32First(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Process32Next(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetProcessTimes(
        IntPtr hProcess,
        out System.Runtime.InteropServices.ComTypes.FILETIME lpCreationTime,
        out System.Runtime.InteropServices.ComTypes.FILETIME lpExitTime,
        out System.Runtime.InteropServices.ComTypes.FILETIME lpKernelTime,
        out System.Runtime.InteropServices.ComTypes.FILETIME lpUserTime);

    [DllImport("ntdll.dll", SetLastError = true)]
    public static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = true)]
    public static extern int NtResumeProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = true)]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        IntPtr processInformation,
        uint processInformationLength,
        out uint returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    private sealed record CachedHashEntry(long FileLength, long LastWriteTicksUtc, string Sha256, long CachedAtTicks);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, CachedHashEntry> _hashCache = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxHashCacheEntries = 4096;

    public static void ClearHashCache() => _hashCache.Clear();

    /// <summary>
    /// Checks if the process runs with elevated Administrator privileges.
    /// </summary>
    public static bool IsProcessElevated(int pid, out string elevationTypeStr)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.IsProcessElevated(pid, out elevationTypeStr);
        }

        elevationTypeStr = "Standard";
        if (!OperatingSystem.IsWindows()) return false;
        if (pid <= 4)
        {
            elevationTypeStr = "System";
            return false;
        }

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero)
        {
            hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
        }

        if (hProcess == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == 5) // ERROR_ACCESS_DENIED even with SeDebugPrivilege indicates Protected Process Light (PPL) or Anti-Cheat
            {
                elevationTypeStr = "Protected (PPL)";
                return true;
            }
            return false;
        }

        try
        {
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out IntPtr hToken))
            {
                int err = Marshal.GetLastWin32Error();
                if (err == 5)
                {
                    elevationTypeStr = "Protected (PPL)";
                    return true;
                }
                return false;
            }

            try
            {
                // 1. Check elevation type (Full / Limited / Default)
                int typeSize = sizeof(int);
                IntPtr pType = Marshal.AllocHGlobal(typeSize);
                try
                {
                    if (GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenElevationType, pType, (uint)typeSize, out _))
                    {
                        var elevType = (TOKEN_ELEVATION_TYPE)Marshal.ReadInt32(pType);
                        if (elevType == TOKEN_ELEVATION_TYPE.TokenElevationTypeFull)
                        {
                            elevationTypeStr = "FullAdmin";
                            return true;
                        }
                        if (elevType == TOKEN_ELEVATION_TYPE.TokenElevationTypeLimited)
                        {
                            elevationTypeStr = "FilteredUser";
                            return false;
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pType);
                }

                // 2. Check TokenElevation boolean
                int elevSize = Marshal.SizeOf<TOKEN_ELEVATION>();
                IntPtr pElev = Marshal.AllocHGlobal(elevSize);
                try
                {
                    if (GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenElevation, pElev, (uint)elevSize, out _))
                    {
                        var elevation = Marshal.PtrToStructure<TOKEN_ELEVATION>(pElev);
                        if (elevation.TokenIsElevated != 0)
                        {
                            elevationTypeStr = "FullAdmin";
                            return true;
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pElev);
                }
            }
            finally
            {
                CloseHandle(hToken);
            }
        }
        catch
        {
            // Ignore access errors on protected processes
        }
        finally
        {
            CloseHandle(hProcess);
        }

        return false;
    }

    /// <summary>
    /// Retrieves full executable image path.
    /// </summary>
    public static string GetProcessExecutablePath(int pid)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.GetProcessExecutablePath(pid);
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                return p.MainModule?.FileName ?? p.ProcessName;
            }
            catch { return string.Empty; }
        }

        if (pid <= 4) return "System";

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero)
        {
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

        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageName(hProcess, 0, sb, ref size))
            {
                return sb.ToString();
            }
        }
        finally
        {
            CloseHandle(hProcess);
        }

        return string.Empty;
    }

    /// <summary>
    /// Retrieves full process command-line via NtQueryInformationProcess (ProcessCommandLineInformation = 60),
    /// with WMI Win32_Process fallback. Only requires PROCESS_QUERY_LIMITED_INFORMATION.
    /// </summary>
    public static string GetProcessCommandLine(int pid)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.GetProcessCommandLine(pid);
        }

        if (!OperatingSystem.IsWindows()) return string.Empty;
        if (pid <= 4) return string.Empty;

        const int ProcessCommandLineInformation = 60;
        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess != IntPtr.Zero)
        {
            try
            {
                uint bufLen = 4096;
                IntPtr buffer = Marshal.AllocHGlobal((int)bufLen);
                try
                {
                    int status = NtQueryInformationProcess(hProcess, ProcessCommandLineInformation, buffer, bufLen, out uint needed);
                    if (status != 0 && needed > bufLen && needed <= 65536)
                    {
                        Marshal.FreeHGlobal(buffer);
                        bufLen = needed;
                        buffer = Marshal.AllocHGlobal((int)bufLen);
                        status = NtQueryInformationProcess(hProcess, ProcessCommandLineInformation, buffer, bufLen, out _);
                    }

                    if (status == 0)
                    {
                        var us = Marshal.PtrToStructure<UNICODE_STRING>(buffer);
                        if (us.Length > 0 && us.Buffer != IntPtr.Zero)
                        {
                            return Marshal.PtrToStringUni(us.Buffer, us.Length / 2) ?? string.Empty;
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            catch { }
            finally
            {
                CloseHandle(hProcess);
            }
        }

        // Fallback to WMI Win32_Process (isolated helper so System.Management is never JIT-loaded on Linux)
        return GetProcessCommandLineWmiFallback(pid);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static string GetProcessCommandLineWmiFallback(int pid)
    {
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                $"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            using var results = searcher.Get();
            foreach (System.Management.ManagementObject obj in results)
            {
                using (obj)
                {
                    return obj["CommandLine"]?.ToString() ?? string.Empty;
                }
            }
        }
        catch { }

        return string.Empty;
    }

    /// <summary>
    /// Retrieves process parent PID and parents map.
    /// </summary>
    public static Dictionary<int, int> GetProcessParentMap()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.GetProcessParentMap();
        }

        var map = new Dictionary<int, int>();
        if (!OperatingSystem.IsWindows()) return map;
        IntPtr hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == IntPtr.Zero || hSnapshot == new IntPtr(-1))
            return map;

        try
        {
            var pe = new PROCESSENTRY32();
            pe.dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>();
            if (Process32First(hSnapshot, ref pe))
            {
                do
                {
                    map[(int)pe.th32ProcessID] = (int)pe.th32ParentProcessID;
                } while (Process32Next(hSnapshot, ref pe));
            }
        }
        finally
        {
            CloseHandle(hSnapshot);
        }

        return map;
    }

    /// <summary>
    /// Computes and caches SHA-256 for a file, keyed and validated against (Length, LastWriteTimeUtc)
    /// so file modifications or replacements immediately invalidate stale hashes. Bounded to 4096 entries.
    /// </summary>
    public static string GetFileSha256(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return string.Empty;

        long fileLength = -1;
        long lastWriteTicks = -1;
        try
        {
            var fi = new FileInfo(filePath);
            fileLength = fi.Length;
            lastWriteTicks = fi.LastWriteTimeUtc.Ticks;
        }
        catch
        {
            return string.Empty;
        }

        if (_hashCache.TryGetValue(filePath, out var cached) &&
            cached.FileLength == fileLength &&
            cached.LastWriteTicksUtc == lastWriteTicks)
        {
            return cached.Sha256;
        }

        try
        {
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] hashBytes = SHA256.HashData(stream);
            string hash = Convert.ToHexString(hashBytes).ToLowerInvariant();

            if (_hashCache.Count > MaxHashCacheEntries)
            {
                foreach (var oldest in _hashCache.OrderBy(kv => kv.Value.CachedAtTicks).Take(_hashCache.Count - (MaxHashCacheEntries / 2)))
                {
                    _hashCache.TryRemove(oldest.Key, out _);
                }
            }

            _hashCache[filePath] = new CachedHashEntry(fileLength, lastWriteTicks, hash, DateTime.UtcNow.Ticks);
            return hash;
        }
        catch
        {
            return string.Empty;
        }
    }

    /// <summary>
    /// Suspends a process by PID.
    /// </summary>
    public static bool SuspendProcess(int pid)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.SuspendProcess(pid);
        }

        if (!OperatingSystem.IsWindows()) return false;
        IntPtr hProcess = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (hProcess == IntPtr.Zero) return false;
        try
        {
            return NtSuspendProcess(hProcess) >= 0;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    /// <summary>
    /// Resumes a process by PID.
    /// </summary>
    public static bool ResumeProcess(int pid)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.ResumeProcess(pid);
        }

        if (!OperatingSystem.IsWindows()) return false;
        IntPtr hProcess = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (hProcess == IntPtr.Zero) return false;
        try
        {
            return NtResumeProcess(hProcess) >= 0;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    /// <summary>
    /// Terminates a process by PID.
    /// </summary>
    public static bool KillProcess(int pid)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.KillProcess(pid);
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                p.Kill();
                return true;
            }
            catch { return false; }
        }

        IntPtr hProcess = OpenProcess(PROCESS_TERMINATE, false, pid);
        if (hProcess == IntPtr.Zero)
        {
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

        try
        {
            return TerminateProcess(hProcess, 1);
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    /// <summary>
    /// Retrieves process creation time in UTC for PID reuse & race condition verification.
    /// </summary>
    public static DateTime? GetProcessCreationTimeUtc(int pid)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxProcessApi.GetProcessCreationTimeUtc(pid);
        }

        if (!OperatingSystem.IsWindows()) return null;
        if (pid <= 4) return null;
        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero) hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero) return null;

        try
        {
            if (GetProcessTimes(hProcess, out var creationFt, out _, out _, out _))
            {
                long fileTime = ((long)creationFt.dwHighDateTime << 32) | (uint)creationFt.dwLowDateTime;
                return DateTime.FromFileTimeUtc(fileTime);
            }
        }
        catch { }
        finally
        {
            CloseHandle(hProcess);
        }
        return null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_USER
    {
        public SID_AND_ATTRIBUTES User;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    /// <summary>
    /// Retrieves the Windows SecurityIdentifier (TokenUser SID) of the specified PID.
    /// Returns null if the process cannot be opened or its token cannot be queried (fail closed).
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static SecurityIdentifier? GetProcessOwnerSid(int pid)
    {
        if (pid <= 4) return null;

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero) hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero) return null;

        try
        {
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out IntPtr hToken))
                return null;

            try
            {
                GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenUser, IntPtr.Zero, 0, out uint needed);
                if (needed == 0 || needed > 65536) return null;

                IntPtr buffer = Marshal.AllocHGlobal((int)needed);
                try
                {
                    if (!GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenUser, buffer, needed, out _))
                        return null;

                    var tokenUser = Marshal.PtrToStructure<TOKEN_USER>(buffer);
                    if (tokenUser.User.Sid == IntPtr.Zero) return null;

                    return new SecurityIdentifier(tokenUser.User.Sid);
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            finally
            {
                CloseHandle(hToken);
            }
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    public record ProcessIdentitySnapshot(
        int Pid,
        bool IsRunning,
        string ProcessName,
        string? ExecutablePath,
        DateTime? CreationTimeUtc);

    public record ProcessEnforcementResult(
        string ActionTaken,
        bool Suspended,
        bool Terminated,
        bool ValidationPassed,
        string Reason);

    private static string NormalizeProcessNameForCompare(string name)
    {
        string fileName = Path.GetFileName(name.Trim());
        return fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? fileName[..^4] : fileName;
    }

    /// <summary>
    /// Pure, deterministic process identity validation against a captured live snapshot.
    /// Fails closed on PID reuse, executable path mismatch, creation timestamp discrepancy,
    /// unreadable creation timestamps, or authentic critical Windows OS processes.
    /// </summary>
    public static bool ValidateProcessSnapshot(
        ProcessIdentitySnapshot live,
        int expectedPid,
        string expectedName,
        string? expectedPath,
        DateTime? expectedCreationTime,
        out string reason,
        int? currentAgentPid = null)
    {
        int selfPid = currentAgentPid ?? Environment.ProcessId;
        if (PlatformPaths.IsSystemOrKernelPid(expectedPid))
        {
            reason = OperatingSystem.IsLinux()
                ? "Init / kernel process (PID <= 1) is protected"
                : "System idle / kernel process (PID <= 4) is protected";
            return false;
        }
        if (expectedPid == selfPid)
        {
            reason = "Target is SysGuard EDR host agent itself";
            return false;
        }
        if (!live.IsRunning || live.Pid != expectedPid)
        {
            reason = $"Process PID {expectedPid} is no longer running";
            return false;
        }

        string currentName = live.ProcessName;
        if (string.IsNullOrWhiteSpace(currentName))
        {
            reason = $"Unable to verify process name for PID {expectedPid}";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(expectedName))
        {
            string cleanExpected = NormalizeProcessNameForCompare(expectedName);
            string cleanCurrent = NormalizeProcessNameForCompare(currentName);
            if (!cleanCurrent.Equals(cleanExpected, StringComparison.OrdinalIgnoreCase))
            {
                reason = $"Process identity mismatch on PID {expectedPid}: expected '{expectedName}' but found '{currentName}' (PID was recycled)";
                return false;
            }
        }

        // Always evaluate critical Windows process protection against the LIVE executable path (not caller input)
        if (Win32TrustedBaseline.IsCriticalWindowsProcess(currentName, live.ExecutablePath))
        {
            reason = $"Process '{currentName}' (PID {expectedPid}) is an inviolable Windows critical OS component";
            return false;
        }

        // Fail closed when expected executable path was supplied and live path is missing or differs
        if (!string.IsNullOrWhiteSpace(expectedPath))
        {
            if (string.IsNullOrWhiteSpace(live.ExecutablePath))
            {
                reason = $"Unable to verify executable path on PID {expectedPid} (fail closed)";
                return false;
            }

            try
            {
                string normExpected = Path.GetFullPath(expectedPath.Trim());
                string normLive = Path.GetFullPath(live.ExecutablePath.Trim());
                if (!normLive.Equals(normExpected, StringComparison.OrdinalIgnoreCase))
                {
                    reason = $"Executable path mismatch on PID {expectedPid}: expected '{normExpected}' but found '{normLive}' (PID was recycled)";
                    return false;
                }
            }
            catch
            {
                reason = $"Invalid executable path during validation on PID {expectedPid} (fail closed)";
                return false;
            }
        }

        // Fail closed when expected creation time was supplied and live creation time is missing or differs
        if (expectedCreationTime.HasValue)
        {
            if (!live.CreationTimeUtc.HasValue)
            {
                reason = $"Unable to verify creation timestamp on PID {expectedPid} (fail closed)";
                return false;
            }

            double diff = Math.Abs((live.CreationTimeUtc.Value - expectedCreationTime.Value).TotalSeconds);
            if (diff > 5.0)
            {
                reason = $"Process creation timestamp discrepancy ({diff:F1}s) on PID {expectedPid}; potential PID reuse";
                return false;
            }
        }

        reason = "Validated";
        return true;
    }

    /// <summary>
    /// Revalidates target PID identity, executable path, creation timestamp, and protected system status
    /// before performing any remedial action. Prevents terminating recycled PIDs or vital OS components.
    /// </summary>
    public static bool RevalidateProcess(
        int pid,
        string expectedName,
        string? expectedPath,
        DateTime? expectedCreationTime,
        out string reason)
    {
        if (PlatformPaths.IsSystemOrKernelPid(pid))
        {
            reason = OperatingSystem.IsLinux()
                ? "Init / kernel process (PID <= 1) is protected"
                : "System idle / kernel process (PID <= 4) is protected";
            return false;
        }
        if (pid == Environment.ProcessId)
        {
            reason = "Target is SysGuard EDR host agent itself";
            return false;
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            if (proc.HasExited)
            {
                reason = $"Process PID {pid} has already exited";
                return false;
            }

            string currentName = proc.ProcessName;
            string livePath = GetProcessExecutablePath(pid);
            DateTime? liveCreation = GetProcessCreationTimeUtc(pid);

            var snapshot = new ProcessIdentitySnapshot(
                pid,
                IsRunning: true,
                ProcessName: currentName,
                ExecutablePath: string.IsNullOrWhiteSpace(livePath) ? null : livePath,
                CreationTimeUtc: liveCreation);

            return ValidateProcessSnapshot(snapshot, pid, expectedName, expectedPath, expectedCreationTime, out reason);
        }
        catch (ArgumentException)
        {
            reason = $"Process PID {pid} is no longer running";
            return false;
        }
        catch (Exception ex)
        {
            reason = $"PID validation error: {ex.Message}";
            return false;
        }
    }

    /// <summary>
    /// Safely suspends a process after pre-flight identity validation and protected baseline enforcement.
    /// </summary>
    public static bool SafeSuspendProcess(
        int pid,
        string expectedName,
        string? expectedPath,
        DateTime? expectedCreationTime,
        out string resultMessage)
    {
        if (!RevalidateProcess(pid, expectedName, expectedPath, expectedCreationTime, out string valReason))
        {
            resultMessage = $"Refused: {valReason}";
            return false;
        }

        bool suspended = SuspendProcess(pid);
        resultMessage = suspended
            ? $"PID {pid} ({expectedName}) suspended cleanly."
            : $"Failed to suspend PID {pid} (Access Denied or PPL).";
        return suspended;
    }

    /// <summary>
    /// Safely terminates a process with pre-flight identity validation and protected baseline enforcement.
    /// </summary>
    public static bool SafeKillProcess(
        int pid,
        string expectedName,
        string? expectedPath,
        DateTime? expectedCreationTime,
        out string resultMessage)
    {
        if (!RevalidateProcess(pid, expectedName, expectedPath, expectedCreationTime, out string valReason))
        {
            resultMessage = $"Refused: {valReason}";
            return false;
        }

        // Suspend threads first to prevent payload unhooking or child spawning
        SuspendProcess(pid);

        bool killed = KillProcess(pid);
        resultMessage = killed ? $"PID {pid} ({expectedName}) terminated cleanly." : $"Failed to terminate PID {pid} (Access Denied or PPL).";
        return killed;
    }

    /// <summary>
    /// Centralized OperationalMode-aware process enforcement gate used by all background defense services.
    /// - MonitorOnly: NEVER suspends or terminates processes.
    /// - DetectAndAlert: Revalidates identity, then suspends only (never terminates).
    /// - ActiveDefense: Revalidates identity, suspends, and terminates only if allowTerminateInActiveDefense is true.
    /// </summary>
    public static ProcessEnforcementResult ExecuteModeAwareEnforcement(
        SysGuard.Backend.Services.Background.OperationalMode mode,
        bool allowTerminateInActiveDefense,
        int pid,
        string expectedName,
        string? expectedPath,
        DateTime? expectedCreationTime,
        Func<int, string, string?, DateTime?, (bool Valid, string Reason)>? validator = null,
        Func<int, bool>? suspendAction = null,
        Func<int, bool>? killAction = null)
    {
        if (mode == SysGuard.Backend.Services.Background.OperationalMode.MonitorOnly)
        {
            return new ProcessEnforcementResult(
                ActionTaken: "MONITORED",
                Suspended: false,
                Terminated: false,
                ValidationPassed: true,
                Reason: "MonitorOnly mode active; automated process suspension and termination are disabled.");
        }

        if (string.IsNullOrWhiteSpace(expectedName))
        {
            return new ProcessEnforcementResult(
                ActionTaken: "VALIDATION_FAILED",
                Suspended: false,
                Terminated: false,
                ValidationPassed: false,
                Reason: "Refused: Expected process name is required for automated enforcement.");
        }

        var (valid, valReason) = validator != null
            ? validator(pid, expectedName, expectedPath, expectedCreationTime)
            : (RevalidateProcess(pid, expectedName, expectedPath, expectedCreationTime, out string r), r);

        if (!valid)
        {
            return new ProcessEnforcementResult(
                ActionTaken: "VALIDATION_FAILED",
                Suspended: false,
                Terminated: false,
                ValidationPassed: false,
                Reason: valReason);
        }

        var doSuspend = suspendAction ?? SuspendProcess;
        var doKill = killAction ?? KillProcess;

        if (mode == SysGuard.Backend.Services.Background.OperationalMode.DetectAndAlert)
        {
            bool suspended = doSuspend(pid);
            return new ProcessEnforcementResult(
                ActionTaken: suspended ? "FROZEN" : "SUSPEND_FAILED",
                Suspended: suspended,
                Terminated: false,
                ValidationPassed: true,
                Reason: suspended ? "Process frozen pending operator decision (DetectAndAlert)." : "Failed to freeze process.");
        }

        // OperationalMode.ActiveDefense
        bool preSuspended = doSuspend(pid);
        if (allowTerminateInActiveDefense)
        {
            bool killed = doKill(pid);
            return new ProcessEnforcementResult(
                ActionTaken: killed ? "TERMINATED" : (preSuspended ? "FROZEN" : "ENFORCEMENT_FAILED"),
                Suspended: preSuspended,
                Terminated: killed,
                ValidationPassed: true,
                Reason: killed ? "Process terminated under ActiveDefense." : "Termination failed.");
        }

        return new ProcessEnforcementResult(
            ActionTaken: preSuspended ? "FROZEN" : "SUSPEND_FAILED",
            Suspended: preSuspended,
            Terminated: false,
            ValidationPassed: true,
            Reason: preSuspended ? "Process frozen pending operator review." : "Failed to freeze process.");
    }

    /// <summary>
    /// Centralized process binary whitelisting helper.
    /// Unifies database insertion and SHA-256 normalization across controllers.
    /// </summary>
    public static async Task<bool> AddHashToWhitelistAsync(
        SysGuard.Backend.Data.SysGuardDbContext db,
        string sha256Hash,
        string processName,
        string? reason)
    {
        if (string.IsNullOrWhiteSpace(sha256Hash)) return false;
        string norm = sha256Hash.ToLowerInvariant();
        bool exists = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(
            db.WhitelistedHashes, w => w.Sha256Hash == norm);

        if (!exists)
        {
            db.WhitelistedHashes.Add(new SysGuard.Backend.Data.Entities.ProcessWhitelistRecord
            {
                Sha256Hash = norm,
                ProcessName = string.IsNullOrEmpty(processName) ? "Process" : processName,
                Reason = reason ?? "Operator whitelisted via SysGuard UI",
                AddedAt = DateTime.UtcNow
            });
            await db.SaveChangesAsync();
        }

        return true;
    }
}

