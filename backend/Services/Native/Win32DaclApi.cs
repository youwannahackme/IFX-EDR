using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SysGuard.Backend.Services.Native;

public static class Win32DaclApi
{
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool SetKernelObjectSecurity(IntPtr handle, int securityInformation, [In] byte[] pSecurityDescriptor);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetCurrentProcess();

    public const int DACL_SECURITY_INFORMATION = 0x00000004;

    /// <summary>
    /// Hardens the current process DACL by denying PROCESS_TERMINATE and PROCESS_SUSPEND_RESUME 
    /// to standard callers, effectively providing user-mode anti-tamper protection.
    /// </summary>
    public static bool ProtectCurrentProcess()
    {
        try
        {
            var dacl = new RawAcl(RawAcl.AclRevision, 2);

            // Allow SYSTEM full access
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            dacl.InsertAce(dacl.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, 0x1FFFFF, systemSid, false, null));

            // Deny PROCESS_TERMINATE (0x0001) & PROCESS_SUSPEND_RESUME (0x0800) & PROCESS_VM_WRITE (0x0020) to Everyone
            var everyoneSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied, 0x0001 | 0x0800 | 0x0020, everyoneSid, false, null));

            var sd = new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent, null, null, null, dacl);
            byte[] binaryForm = new byte[sd.BinaryLength];
            sd.GetBinaryForm(binaryForm, 0);

            return SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, binaryForm);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[AntiTamper] DACL warning: {ex.Message}");
            return false;
        }
    }
}
