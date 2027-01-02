using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static class Win32SecurityApi
{
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    private const int ERROR_SUCCESS = 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES
    {
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privileges;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool LookupPrivilegeValue(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr hObject);

    /// <summary>
    /// Acquires SeDebugPrivilege on Windows (or reports Linux root/capability context on Linux)
    /// so SysGuard can inspect processes, memory, and tokens.
    /// </summary>
    public static bool EnableSeDebugPrivilege()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxSecurityApi.EnableDebugPrivileges();
        }

        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return EnableSeDebugPrivilegeWindows();
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool EnableSeDebugPrivilegeWindows()
    {
        try
        {
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out IntPtr hToken))
            {
                try
                {
                    if (LookupPrivilegeValue(null, "SeDebugPrivilege", out LUID luid))
                    {
                        var tp = new TOKEN_PRIVILEGES
                        {
                            PrivilegeCount = 1,
                            Privileges = new LUID_AND_ATTRIBUTES
                            {
                                Luid = luid,
                                Attributes = SE_PRIVILEGE_ENABLED
                            }
                        };

                        if (AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                        {
                            int win32Err = Marshal.GetLastWin32Error();
                            if (win32Err == ERROR_SUCCESS)
                            {
                                Console.WriteLine("[Security] SeDebugPrivilege acquired successfully.");
                                return true;
                            }

                            Console.WriteLine($"[Security] SeDebugPrivilege not assigned (Win32 error {win32Err}). Running with standard token.");
                            return false;
                        }
                    }
                }
                finally
                {
                    CloseHandle(hToken);
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Security] SeDebugPrivilege notice: {ex.Message}");
        }

        return false;
    }

    /// <summary>
    /// Enforces strict NTFS DACLs on Windows (inheritance disabled; SYSTEM, Administrators, current user)
    /// or strict POSIX 0700 owner-only permissions on Linux/Unix.
    /// </summary>
    public static bool SecureVaultDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath)) return false;

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            return LinuxSecurityApi.SecureVaultDirectory(directoryPath);
        }

        if (!OperatingSystem.IsWindows())
        {
            try { Directory.CreateDirectory(directoryPath); return true; } catch { return false; }
        }

        return SecureVaultDirectoryWindows(directoryPath);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool SecureVaultDirectoryWindows(string directoryPath)
    {
        try
        {
            if (!Directory.Exists(directoryPath))
            {
                Directory.CreateDirectory(directoryPath);
            }

            var dInfo = new DirectoryInfo(directoryPath);
            var dSec = new DirectorySecurity();

            // Disable ACL inheritance and strip all inherited permissive ACEs (e.g. C:\ProgramData BUILTIN\Users)
            dSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            dSec.AddAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            dSec.AddAccessRule(new FileSystemAccessRule(
                adminSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            // Grant active application user SID access so the owning user's SysGuard instance can read/write vault artifacts
            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser != null && !currentUser.Equals(systemSid) && !currentUser.Equals(adminSid))
            {
                dSec.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            dInfo.SetAccessControl(dSec);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SysGuard ACL] Notice securing '{directoryPath}': {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Verifies that a directory has isolated owner-only permissions on Windows (NTFS ACL) or Linux (POSIX 0700).
    /// </summary>
    public static bool VerifyDirectoryIsolation(string directoryPath, out string details)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            return LinuxSecurityApi.VerifyDirectoryIsolation(directoryPath, out details);
        }

        if (!OperatingSystem.IsWindows())
        {
            details = "Unsupported OS for ACL verification.";
            return false;
        }

        return VerifyDirectoryIsolationWindows(directoryPath, out details);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool VerifyDirectoryIsolationWindows(string directoryPath, out string details)
    {
        details = string.Empty;
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
        {
            details = "Directory does not exist.";
            return false;
        }

        try
        {
            var dInfo = new DirectoryInfo(directoryPath);
            var dSec = dInfo.GetAccessControl();

            if (!dSec.AreAccessRulesProtected)
            {
                details = "Directory ACL inheritance is still enabled (AreAccessRulesProtected == false).";
                return false;
            }

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var currentUserSid = WindowsIdentity.GetCurrent().User;

            var forbiddenSids = new[]
            {
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null)
            };

            var rules = dSec.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
            bool hasSystem = false;
            bool hasAdmin = false;

            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.IdentityReference is not SecurityIdentifier sid) continue;
                if (rule.AccessControlType != AccessControlType.Allow) continue;

                if (forbiddenSids.Any(f => f.Equals(sid)))
                {
                    details = $"Disallowed identity '{sid.Value}' still has Allow access ({rule.FileSystemRights}).";
                    return false;
                }

                bool isAllowedSid = sid.Equals(systemSid) ||
                                    sid.Equals(adminSid) ||
                                    (currentUserSid != null && sid.Equals(currentUserSid));
                if (!isAllowedSid)
                {
                    details = $"Unexpected identity '{sid.Value}' has Allow access ({rule.FileSystemRights}).";
                    return false;
                }

                if (sid.Equals(systemSid)) hasSystem = true;
                if (sid.Equals(adminSid)) hasAdmin = true;
            }

            if (!hasSystem || !hasAdmin)
            {
                details = "Directory ACL is missing required SYSTEM or Administrators FullControl rules.";
                return false;
            }

            details = "Verified isolated ACL (inheritance disabled; restricted to SYSTEM, Administrators, and current user).";
            return true;
        }
        catch (Exception ex)
        {
            details = $"ACL verification failed: {ex.Message}";
            return false;
        }
    }

    [DllImport("psapi.dll")]
    private static extern bool EmptyWorkingSet(IntPtr hProcess);

    public static void TrimWorkingSet()
    {
        try
        {
            GC.Collect(2, GCCollectionMode.Aggressive, true, true);
            GC.WaitForPendingFinalizers();
            GC.Collect(2, GCCollectionMode.Aggressive, true, true);
            if (OperatingSystem.IsWindows())
            {
                EmptyWorkingSet(GetCurrentProcess());
            }
        }
        catch { }
    }
}
