using System;
using Xunit;
using SysGuard.Backend.Services.Native;

namespace SysGuard.Tests
{
    [Trait("Category", "Unit")]
    public class ProcessSafetyTests
    {
        [Theory]
        [InlineData("csrss.exe", @"C:\Windows\System32\csrss.exe")]
        [InlineData("smss.exe", @"C:\Windows\System32\smss.exe")]
        [InlineData("wininit.exe", @"C:\Windows\System32\wininit.exe")]
        [InlineData("services.exe", @"C:\Windows\System32\services.exe")]
        [InlineData("lsass.exe", @"C:\Windows\System32\lsass.exe")]
        [InlineData("svchost.exe", @"C:\Windows\System32\svchost.exe")]
        [InlineData("dwm.exe", @"C:\Windows\System32\dwm.exe")]
        [InlineData("explorer.exe", @"C:\Windows\explorer.exe")]
        [InlineData("MsMpEng.exe", @"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe")]
        public void IsCriticalWindowsProcess_IdentifiesSystemVitalProcesses(string processName, string processPath)
        {
            bool isCritical = Win32TrustedBaseline.IsCriticalWindowsProcess(processName, processPath);
            Assert.True(isCritical, $"{processName} must be recognized as critical to prevent OS crash");
        }

        [Theory]
        [InlineData("mimikatz.exe", @"C:\Temp\mimikatz.exe")]
        [InlineData("payload.exe", @"C:\Users\Public\payload.exe")]
        [InlineData("netcat.exe", @"C:\Tools\nc.exe")]
        [InlineData("powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
        [InlineData("cmd.exe", @"C:\Windows\System32\cmd.exe")]
        public void IsCriticalWindowsProcess_AllowsNonCriticalProcessesToRemainRemediable(string processName, string processPath)
        {
            bool isCritical = Win32TrustedBaseline.IsCriticalWindowsProcess(processName, processPath);
            Assert.False(isCritical, $"{processName} is not a system-vital process and should be terminable if compromised");
        }

        [Fact]
        public void RevalidateProcess_NonExistentPid_ReturnsFalse()
        {
            // PID 99999999 should not exist
            int nonExistentPid = 99999999;
            DateTime fakeCreationTime = DateTime.UtcNow.AddHours(-1);

            bool isValid = Win32ProcessApi.RevalidateProcess(
                nonExistentPid,
                "fake.exe",
                @"C:\fake.exe",
                fakeCreationTime,
                out string failureReason);

            Assert.False(isValid);
            Assert.Contains("no longer running", failureReason);
        }

        [Fact]
        public void SafeKillProcess_RefusesToKillCriticalSystemProcess()
        {
            // Attempting to invoke SafeKill on a critical process must fail defensively
            bool killed = Win32ProcessApi.SafeKillProcess(
                4, // System PID
                "System",
                "",
                DateTime.UtcNow,
                out string resultMsg);

            Assert.False(killed);
            Assert.Contains("Refused", resultMsg);
        }
    }
}
