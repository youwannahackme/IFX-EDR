using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.AspNetCore.Http;
using Xunit;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Services.Background;
using SysGuard.Backend.Services.Forensics;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Security;

namespace SysGuard.Tests;

[Trait("Category", "Unit")]
public class Phase1SecurityRemediationTests
{
    // =========================================================================
    // 1. COMMAND & INPUT INJECTION TESTS (Firewall + Persistence)
    // =========================================================================

    [Theory]
    [InlineData("1.2.3.4\" enable=no & calc.exe")]
    [InlineData("1.2.3.4; net user pwned /add")]
    [InlineData("evil.example.com")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("0.0.0.0")]
    [InlineData("1.2.3.4\r\naction=allow")]
    [InlineData("")]
    public void Firewall_TryValidateIpAddress_RejectsInjectionAndDisallowedTargets(string badIp)
    {
        bool valid = Win32FirewallApi.TryValidateIpAddress(badIp, out var parsed, out string err);

        Assert.False(valid);
        Assert.Null(parsed);
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("203.0.113.42")]
    [InlineData("2001:db8::1")]
    public void Firewall_TryValidateIpAddress_AcceptsValidRemoteIps(string goodIp)
    {
        bool valid = Win32FirewallApi.TryValidateIpAddress(goodIp, out var parsed, out string err);

        Assert.True(valid, err);
        Assert.NotNull(parsed);
    }

    [Theory]
    [InlineData(@"C:\Temp\evil.exe"" action=allow & calc.exe")]
    [InlineData(@"C:\Temp\..\..\Windows\System32\cmd.exe")]
    [InlineData(@"relative\path\malware.exe")]
    [InlineData(@"C:\Temp\script.ps1")]
    [InlineData(@"C:\Temp\wild*.exe")]
    public void Firewall_TryValidateExecutablePath_RejectsInjectionTraversalAndNonExe(string badPath)
    {
        bool valid = Win32FirewallApi.TryValidateExecutablePath(badPath, out _, out string err, requireFileExists: false);

        Assert.False(valid);
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Theory]
    [InlineData(@"SysGuard_Block_IP_1_2_3_4"" dir=in")]
    [InlineData("Core Networking - DNS (UDP-Out)")]
    [InlineData("SysGuard_Block_IP_1;calc")]
    [InlineData("")]
    public void Firewall_TryValidateRuleName_RejectsNonManagedOrInjectedNames(string badRuleName)
    {
        bool valid = Win32FirewallApi.TryValidateRuleName(badRuleName, out string err);

        Assert.False(valid);
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Theory]
    [InlineData(@"\EvilTask"" /f & calc.exe")]
    [InlineData(@"\..\Windows\SystemTask")]
    [InlineData(@"NoLeadingSlashTask")]
    [InlineData(@"\Microsoft\Windows\Defrag\ScheduledDefrag")]
    [InlineData(@"\Task;whoami")]
    public void Persistence_ValidateScheduledTaskPath_RejectsInjectionAndCoreWindowsTasks(string badTask)
    {
        bool valid = Win32PersistenceApi.ValidateScheduledTaskPath(badTask, out _, out string err);

        Assert.False(valid);
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Fact]
    public void Persistence_ValidateScheduledTaskPath_AcceptsSafeCustomTaskPath()
    {
        bool valid = Win32PersistenceApi.ValidateScheduledTaskPath(@"\CustomVendor\Updater_Task-1", out string normalized, out string err);

        Assert.True(valid, err);
        Assert.Equal(@"\CustomVendor\Updater_Task-1", normalized);
    }

    [Theory]
    [InlineData("Evil' OR Name LIKE '%")]
    [InlineData("Consumer\"; calc.exe")]
    [InlineData(@"Consumer\..\Evil")]
    [InlineData("Consumer\nNextLine")]
    public void Persistence_ValidateWmiConsumerName_RejectsWqlInjectionPayloads(string badName)
    {
        bool valid = Win32PersistenceApi.ValidateWmiConsumerName(badName, out string err);

        Assert.False(valid);
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Fact]
    public void Persistence_DeletePersistenceEntry_RefusesPrefixedProtectedServices()
    {
        var req = new Win32PersistenceApi.DeletePersistenceRequest(
            Category: "DllExtension",
            Location: @"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend",
            Name: "Service: WinDefend",
            TargetPath: @"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe");

        bool ok = Win32PersistenceApi.DeletePersistenceEntry(req, out string err);

        Assert.False(ok);
        Assert.Contains("Refused", err);
    }

    // =========================================================================
    // 2. PATH TRAVERSAL & ARBITRARY DELETION TESTS
    // =========================================================================

    [Theory]
    [InlineData("User Startup", @"..\..\Windows\win.ini")]
    [InlineData("User Startup", @"..\Desktop\important.txt")]
    [InlineData("User Startup", @"C:\Windows\System32\notepad.exe")]
    [InlineData("User Startup", "desktop.ini")]
    [InlineData(@"C:\Users\Public", "anything.lnk")]
    public void Persistence_ResolveSafeStartupFilePath_BlocksTraversalAndArbitraryPaths(string location, string fileName)
    {
        string tempStartup = Path.Combine(Path.GetTempPath(), $"sysguard_startup_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempStartup);
        try
        {
            bool ok = Win32PersistenceApi.ResolveSafeStartupFilePath(
                location,
                fileName,
                out _,
                out string err,
                overrideUserStartupDir: tempStartup,
                overrideCommonStartupDir: tempStartup);

            Assert.False(ok);
            Assert.False(string.IsNullOrWhiteSpace(err));
        }
        finally
        {
            try { Directory.Delete(tempStartup, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Persistence_ResolveSafeStartupFilePath_AllowsLegitimateFileInsideStartupDirOnly()
    {
        string tempStartup = Path.Combine(Path.GetTempPath(), $"sysguard_startup_ok_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempStartup);
        string baitFile = Path.Combine(tempStartup, "suspicious_app.lnk");
        File.WriteAllText(baitFile, "dummy");

        try
        {
            bool ok = Win32PersistenceApi.ResolveSafeStartupFilePath(
                "User Startup",
                "suspicious_app.lnk",
                out string resolved,
                out string err,
                overrideUserStartupDir: tempStartup);

            Assert.True(ok, err);
            Assert.Equal(Path.GetFullPath(baitFile), resolved);
        }
        finally
        {
            try { Directory.Delete(tempStartup, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip", "Start")]
    [InlineData(@"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit")]
    [InlineData(@"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell")]
    [InlineData(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\..\Run", "Evil")]
    [InlineData(@"HKCU\Control Panel\Desktop", "Wallpaper")]
    public void Persistence_ValidateRegistryDeleteTarget_BlocksNonAllowlistedKeys(string location, string valueName)
    {
        if (!OperatingSystem.IsWindows()) return;
        bool ok = Win32PersistenceApi.ValidateRegistryDeleteTarget(location, valueName, out var root, out _, out string err);

        Assert.False(ok);
        Assert.Null(root);
        Assert.Contains("Refused", err);
    }

    [Fact]
    public void Persistence_ValidateRegistryDeleteTarget_AllowsExplicitRunKeyOnly()
    {
        if (!OperatingSystem.IsWindows()) return;
        bool ok = Win32PersistenceApi.ValidateRegistryDeleteTarget(
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "SuspiciousUpdater",
            out var root,
            out string subKey,
            out string err);

        Assert.True(ok, err);
        Assert.NotNull(root);
        Assert.Equal(@"Software\Microsoft\Windows\CurrentVersion\Run", subKey);
    }

    [Theory]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\..\Winlogon", "IFEO")]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages")]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\EventLog", "Service: EventLog")]
    public void Persistence_ValidateDllExtensionDeleteTarget_BlocksArbitraryOrSafetyLockedKeys(string location, string name)
    {
        if (!OperatingSystem.IsWindows()) return;
        var req = new Win32PersistenceApi.DeletePersistenceRequest("DllExtension", location, name, "");
        bool ok = Win32PersistenceApi.ValidateDllExtensionDeleteTarget(req, out _, out _, out _, out _, out string err);

        Assert.False(ok);
        Assert.Contains("Refused", err);
    }

    // =========================================================================
    // 3. UNAUTHORIZED GET REQUESTS, BOOTSTRAP & WEBSOCKET TICKET TESTS
    // =========================================================================

    [Theory]
    [InlineData("/api/vault")]
    [InlineData("/api/vault/inc-1/image/snapshot")]
    [InlineData("/api/vault/inc-1/image/webcam")]
    [InlineData("/api/vault/inc-1/audio")]
    [InlineData("/api/settings")]
    [InlineData("/api/processes")]
    [InlineData("/api/network")]
    [InlineData("/api/network/dns-cache")]
    [InlineData("/api/persistence")]
    [InlineData("/api/spyware")]
    [InlineData("/api/personaldefense/status")]
    public void ApiAuth_SensitiveGetEndpoints_RejectMissingOrInvalidTokenWith401(string path)
    {
        var (allowedMissing, statusMissing, _, _) = LocalApiSecurityManager.AuthorizeApiRequest(path, "GET", null);
        var (allowedWrong, statusWrong, _, _) = LocalApiSecurityManager.AuthorizeApiRequest(path, "GET", "wrong_token");

        Assert.False(allowedMissing);
        Assert.Equal(StatusCodes.Status401Unauthorized, statusMissing);
        Assert.False(allowedWrong);
        Assert.Equal(StatusCodes.Status401Unauthorized, statusWrong);
    }

    [Theory]
    [InlineData("/api/vault")]
    [InlineData("/api/vault/inc-1/image/snapshot")]
    [InlineData("/api/vault/inc-1/audio")]
    [InlineData("/api/settings")]
    public void ApiAuth_SensitiveGetEndpoints_AllowValidSessionToken(string path)
    {
        string token = LocalApiSecurityManager.CurrentSessionToken;
        var (allowed, status, _, _) = LocalApiSecurityManager.AuthorizeApiRequest(path, "GET", token);

        Assert.True(allowed);
        Assert.Equal(StatusCodes.Status200OK, status);
    }

    [Fact]
    public void TokenBootstrap_RejectsOriginlessCurlStyleRequest()
    {
        var ctx = new DefaultHttpContext();
        ctx.Connection.RemoteIpAddress = IPAddress.Loopback;
        ctx.Request.Method = "GET";

        var (allowed, status, _) = LocalApiSecurityManager.AuthorizeTokenBootstrap(
            ctx,
            peerVerifier: _ => (true, "MockSameUser"));

        Assert.False(allowed);
        Assert.Equal(StatusCodes.Status403Forbidden, status);
    }

    [Fact]
    public void TokenBootstrap_RejectsCrossSiteOrNoneSecFetchSite()
    {
        foreach (string badFetchSite in new[] { "cross-site", "same-site", "none", "" })
        {
            var ctx = new DefaultHttpContext();
            ctx.Connection.RemoteIpAddress = IPAddress.Loopback;
            ctx.Request.Method = "POST";
            if (!string.IsNullOrEmpty(badFetchSite))
                ctx.Request.Headers["Sec-Fetch-Site"] = badFetchSite;
            ctx.Request.Headers["Origin"] = "http://127.0.0.1:5050";
            ctx.Request.Headers["X-SysGuard-Client"] = "web-ui";

            var (allowed, status, _) = LocalApiSecurityManager.AuthorizeTokenBootstrap(
                ctx,
                peerVerifier: _ => (true, "MockSameUser"));

            Assert.False(allowed);
            Assert.Equal(StatusCodes.Status403Forbidden, status);
        }
    }

    [Fact]
    public void TokenBootstrap_RejectsDifferentWindowsUserEvenWithValidBrowserHeaders()
    {
        var ctx = new DefaultHttpContext();
        ctx.Connection.RemoteIpAddress = IPAddress.Loopback;
        ctx.Request.Method = "POST";
        ctx.Request.Headers["Sec-Fetch-Site"] = "same-origin";
        ctx.Request.Headers["Origin"] = "http://127.0.0.1:5050";
        ctx.Request.Headers["X-SysGuard-Client"] = "web-ui";

        var (allowed, status, reason) = LocalApiSecurityManager.AuthorizeTokenBootstrap(
            ctx,
            peerVerifier: _ => (false, "Peer PID belongs to a different Windows user account."));

        Assert.False(allowed);
        Assert.Equal(StatusCodes.Status403Forbidden, status);
        Assert.Contains("different Windows user", reason);
    }

    [Fact]
    public void TokenBootstrap_AllowsSameWindowsUserSameOriginSpaRequest()
    {
        var ctx = new DefaultHttpContext();
        ctx.Connection.RemoteIpAddress = IPAddress.Loopback;
        ctx.Request.Method = "POST";
        ctx.Request.Headers["Sec-Fetch-Site"] = "same-origin";
        ctx.Request.Headers["Origin"] = "http://127.0.0.1:5050";
        ctx.Request.Headers["X-SysGuard-Client"] = "web-ui";

        var (allowed, status, reason) = LocalApiSecurityManager.AuthorizeTokenBootstrap(
            ctx,
            peerVerifier: _ => (true, "Verified same Windows user SID."));

        Assert.True(allowed, reason);
        Assert.Equal(StatusCodes.Status200OK, status);
    }

    [Fact]
    public void WebSocketAuth_SingleUseTicketWorksOnceAndRejectsReplayAndLegacyQueryToken()
    {
        string ticket = LocalApiSecurityManager.IssueWebSocketTicket(TimeSpan.FromSeconds(30));

        // 1. First use succeeds
        var ctx1 = new DefaultHttpContext();
        ctx1.Request.Headers["Origin"] = "http://127.0.0.1:5050";
        ctx1.Request.QueryString = new QueryString($"?ticket={ticket}");
        var (ok1, _, reason1) = LocalApiSecurityManager.AuthorizeWebSocketUpgrade(ctx1);
        Assert.True(ok1, reason1);

        // 2. Replay of same ticket fails closed
        var ctx2 = new DefaultHttpContext();
        ctx2.Request.Headers["Origin"] = "http://127.0.0.1:5050";
        ctx2.Request.QueryString = new QueryString($"?ticket={ticket}");
        var (ok2, status2, _) = LocalApiSecurityManager.AuthorizeWebSocketUpgrade(ctx2);
        Assert.False(ok2);
        Assert.Equal(StatusCodes.Status401Unauthorized, status2);

        // 3. Legacy long-lived ?token= query parameter is rejected
        var ctx3 = new DefaultHttpContext();
        ctx3.Request.Headers["Origin"] = "http://127.0.0.1:5050";
        ctx3.Request.QueryString = new QueryString($"?token={LocalApiSecurityManager.CurrentSessionToken}");
        var (ok3, status3, _) = LocalApiSecurityManager.AuthorizeWebSocketUpgrade(ctx3);
        Assert.False(ok3);
        Assert.Equal(StatusCodes.Status401Unauthorized, status3);

        // 4. Cross-origin WS rejected with 403
        string ticket2 = LocalApiSecurityManager.IssueWebSocketTicket();
        var ctx4 = new DefaultHttpContext();
        ctx4.Request.Headers["Origin"] = "https://evil.example";
        ctx4.Request.QueryString = new QueryString($"?ticket={ticket2}");
        var (ok4, status4, _) = LocalApiSecurityManager.AuthorizeWebSocketUpgrade(ctx4);
        Assert.False(ok4);
        Assert.Equal(StatusCodes.Status403Forbidden, status4);
    }

    [Theory]
    [InlineData("http://evil.example/steal", false)]
    [InlineData("https://evil.example/api/webhooks/123/abc", false)]
    [InlineData("http://discord.com/api/webhooks/123/abc", false)]
    [InlineData("https://discord.com/api/webhooks/123456789/validToken", true)]
    [InlineData("", true)]
    public void Settings_DiscordWebhookUrlValidation_BlocksArbitrarySsrfUrls(string url, bool expectedValid)
    {
        bool ok = SettingsController.IsValidDiscordWebhookUrl(url, out _);
        Assert.Equal(expectedValid, ok);
    }

    // =========================================================================
    // 4. VAULT WINDOWS NTFS ACL ISOLATION TESTS (Isolated Temp Dir)
    // =========================================================================

    [Fact]
    public void VaultAcl_SecureVaultDirectory_DisablesInheritanceAndRemovesBuiltinUsers()
    {
        string tempVault = Path.Combine(Path.GetTempPath(), $"sysguard_vault_acl_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempVault);
        try
        {
            if (OperatingSystem.IsWindows())
            {
                // Explicitly add BUILTIN\Users first to simulate C:\ProgramData permissive inheritance
                var dirInfo = new DirectoryInfo(tempVault);
                var permissive = dirInfo.GetAccessControl();
                var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                permissive.AddAccessRule(new FileSystemAccessRule(
                    usersSid,
                    FileSystemRights.ReadAndExecute,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                dirInfo.SetAccessControl(permissive);
            }
            else if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                File.SetUnixFileMode(tempVault,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                    UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }

            // Apply hardening via VaultStorageManager (and SecureVaultDirectory)
            var manager = new VaultStorageManager(tempVault);
            var incidentPaths = manager.CreateIncidentVault("test_proc.exe", 1234);

            Assert.True(Win32SecurityApi.VerifyDirectoryIsolation(tempVault, out string rootDetails), rootDetails);
            Assert.True(Win32SecurityApi.VerifyDirectoryIsolation(incidentPaths.DirectoryPath, out string incDetails), incDetails);
        }
        finally
        {
            try { Directory.Delete(tempVault, recursive: true); } catch { }
        }
    }

    // =========================================================================
    // 5. OPERATIONAL MODE & PROCESS SAFETY REGRESSION TESTS
    // =========================================================================

    [Fact]
    public void OperationalMode_MonitorOnly_NeverSuspendsOrTerminates()
    {
        bool suspendCalled = false;
        bool killCalled = false;

        var res = Win32ProcessApi.ExecuteModeAwareEnforcement(
            OperationalMode.MonitorOnly,
            allowTerminateInActiveDefense: true,
            pid: 4242,
            expectedName: "malware.exe",
            expectedPath: @"C:\Temp\malware.exe",
            expectedCreationTime: DateTime.UtcNow,
            validator: (_, _, _, _) => (true, "Validated"),
            suspendAction: _ => { suspendCalled = true; return true; },
            killAction: _ => { killCalled = true; return true; });

        Assert.Equal("MONITORED", res.ActionTaken);
        Assert.False(suspendCalled);
        Assert.False(killCalled);
        Assert.False(res.Suspended);
        Assert.False(res.Terminated);
    }

    [Fact]
    public void OperationalMode_DetectAndAlert_SuspendsOnlyAfterValidationAndNeverTerminates()
    {
        bool suspendCalled = false;
        bool killCalled = false;

        var res = Win32ProcessApi.ExecuteModeAwareEnforcement(
            OperationalMode.DetectAndAlert,
            allowTerminateInActiveDefense: true,
            pid: 4242,
            expectedName: "malware.exe",
            expectedPath: @"C:\Temp\malware.exe",
            expectedCreationTime: DateTime.UtcNow,
            validator: (_, _, _, _) => (true, "Validated"),
            suspendAction: _ => { suspendCalled = true; return true; },
            killAction: _ => { killCalled = true; return true; });

        Assert.Equal("FROZEN", res.ActionTaken);
        Assert.True(suspendCalled);
        Assert.False(killCalled);
        Assert.True(res.Suspended);
        Assert.False(res.Terminated);
    }

    [Fact]
    public void OperationalMode_ActiveDefense_SuspendsAndTerminatesOnlyWhenValidated()
    {
        bool suspendCalled = false;
        bool killCalled = false;

        var okRes = Win32ProcessApi.ExecuteModeAwareEnforcement(
            OperationalMode.ActiveDefense,
            allowTerminateInActiveDefense: true,
            pid: 4242,
            expectedName: "malware.exe",
            expectedPath: @"C:\Temp\malware.exe",
            expectedCreationTime: DateTime.UtcNow,
            validator: (_, _, _, _) => (true, "Validated"),
            suspendAction: _ => { suspendCalled = true; return true; },
            killAction: _ => { killCalled = true; return true; });

        Assert.Equal("TERMINATED", okRes.ActionTaken);
        Assert.True(suspendCalled);
        Assert.True(killCalled);

        // When validation fails (e.g. PID recycled or critical process), ActiveDefense must fail closed
        suspendCalled = false;
        killCalled = false;
        var blockedRes = Win32ProcessApi.ExecuteModeAwareEnforcement(
            OperationalMode.ActiveDefense,
            allowTerminateInActiveDefense: true,
            pid: 4242,
            expectedName: "malware.exe",
            expectedPath: @"C:\Temp\malware.exe",
            expectedCreationTime: DateTime.UtcNow,
            validator: (_, _, _, _) => (false, "PID was recycled"),
            suspendAction: _ => { suspendCalled = true; return true; },
            killAction: _ => { killCalled = true; return true; });

        Assert.Equal("VALIDATION_FAILED", blockedRes.ActionTaken);
        Assert.False(blockedRes.ValidationPassed);
        Assert.False(suspendCalled);
        Assert.False(killCalled);
    }

    [Fact]
    public void ProcessValidation_DetectsPidReuse_PathMismatch_AndMissingCreationTimeFailClosed()
    {
        var t0 = new DateTime(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);

        // 1. Name changed (PID recycled to another binary)
        var recycledName = new Win32ProcessApi.ProcessIdentitySnapshot(5555, true, "notepad", @"C:\Windows\System32\notepad.exe", t0);
        Assert.False(Win32ProcessApi.ValidateProcessSnapshot(recycledName, 5555, "malware.exe", @"C:\Temp\malware.exe", t0, out string r1));
        Assert.Contains("identity mismatch", r1);

        // 2. Same name, different executable path (PID recycled or masquerading)
        var pathChanged = new Win32ProcessApi.ProcessIdentitySnapshot(5555, true, "app", @"C:\Program Files\Legit\app.exe", t0);
        Assert.False(Win32ProcessApi.ValidateProcessSnapshot(pathChanged, 5555, "app.exe", @"C:\Temp\app.exe", t0, out string r2));
        Assert.Contains("path mismatch", r2, StringComparison.OrdinalIgnoreCase);

        // 3. Same name & path, creation timestamp drifted > 5s (PID reuse)
        var timeChanged = new Win32ProcessApi.ProcessIdentitySnapshot(5555, true, "app", @"C:\Temp\app.exe", t0.AddSeconds(30));
        Assert.False(Win32ProcessApi.ValidateProcessSnapshot(timeChanged, 5555, "app.exe", @"C:\Temp\app.exe", t0, out string r3));
        Assert.Contains("timestamp discrepancy", r3);

        // 4. Expected creation time supplied, live creation time unreadable -> FAIL CLOSED
        var unreadableTime = new Win32ProcessApi.ProcessIdentitySnapshot(5555, true, "app", @"C:\Temp\app.exe", null);
        Assert.False(Win32ProcessApi.ValidateProcessSnapshot(unreadableTime, 5555, "app.exe", @"C:\Temp\app.exe", t0, out string r4));
        Assert.Contains("fail closed", r4);

        // 5. Exact match -> passes
        var exactMatch = new Win32ProcessApi.ProcessIdentitySnapshot(5555, true, "app", @"C:\Temp\app.exe", t0.AddSeconds(1));
        Assert.True(Win32ProcessApi.ValidateProcessSnapshot(exactMatch, 5555, "app.exe", @"C:\Temp\app.exe", t0, out string r5), r5);
    }

    [Fact]
    public void CriticalProcessProtection_ProtectsAuthenticSystemBinaries_AllowsRemediatingMasqueraders()
    {
        // Authentic system binaries remain protected
        Assert.True(Win32TrustedBaseline.IsCriticalWindowsProcess("svchost.exe", @"C:\Windows\System32\svchost.exe"));
        Assert.True(Win32TrustedBaseline.IsCriticalWindowsProcess("lsass.exe", @"C:\Windows\System32\lsass.exe"));
        Assert.True(Win32TrustedBaseline.IsCriticalWindowsProcess("explorer.exe", @"C:\Windows\explorer.exe"));
        Assert.True(Win32TrustedBaseline.IsCriticalWindowsProcess("MsMpEng.exe", @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"));

        // Unknown/unreadable path fails safe to protected
        Assert.True(Win32TrustedBaseline.IsCriticalWindowsProcess("svchost.exe", null));

        // Malware masquerading as critical process outside authentic Windows directories is NOT protected
        Assert.False(Win32TrustedBaseline.IsCriticalWindowsProcess("svchost.exe", @"C:\Temp\svchost.exe"));
        Assert.False(Win32TrustedBaseline.IsCriticalWindowsProcess("lsass.exe", @"C:\Users\Public\lsass.exe"));
        Assert.False(Win32TrustedBaseline.IsCriticalWindowsProcess("explorer.exe", @"C:\Users\Public\explorer.exe"));

        // Browser process normalization does not mangle dotted executable names
        Assert.True(Win32TrustedBaseline.IsLegitimateBrowserProcess("SysGuard.Backend"));
        Assert.True(Win32TrustedBaseline.IsLegitimateBrowserProcess("SysGuard.Backend.exe"));
    }

    // =========================================================================
    // 6. NATIVE RESOURCE CLEANUP & DNS DOMAIN BOUNDARY TESTS
    // =========================================================================

    [Fact]
    public void DnsCache_EnumerateAndFreeDnsCache_FreesAllNodesAndNameBuffersOnSuccessAndException()
    {
        // Build a synthetic 3-node native linked list (no real OS heap pointers touched)
        var node1 = new IntPtr(0x1001);
        var name1 = new IntPtr(0x2001);
        var node2 = new IntPtr(0x1002);
        var name2 = new IntPtr(0x2002);
        var node3 = new IntPtr(0x1003);
        var name3 = new IntPtr(0x2003);

        var table = new Dictionary<IntPtr, Win32DnsApi.DNS_CACHE_ENTRY>
        {
            [node1] = new() { pNext = node2, pszName = name1, wType = 1 },
            [node2] = new() { pNext = node3, pszName = name2, wType = 28 },
            [node3] = new() { pNext = IntPtr.Zero, pszName = name3, wType = 1 }
        };
        var names = new Dictionary<IntPtr, string>
        {
            [name1] = "api.github.com",
            [name2] = "evilgoogle.com",
            [name3] = "dropper.top"
        };

        // Case A: Normal traversal frees all 3 nodes + all 3 name buffers with DnsFreeFlat
        var freedSuccess = new List<(IntPtr Ptr, int FreeType)>();
        var items = Win32DnsApi.EnumerateAndFreeDnsCache(
            node1,
            ptr => table[ptr],
            ptr => names[ptr],
            (ptr, ft) => freedSuccess.Add((ptr, ft)));

        Assert.Equal(3, items.Count);
        Assert.Equal(6, freedSuccess.Count);
        Assert.All(freedSuccess, f => Assert.Equal(Win32DnsApi.DnsFreeFlat, f.FreeType));
        Assert.Contains((node1, 0), freedSuccess);
        Assert.Contains((name1, 0), freedSuccess);
        Assert.Contains((node2, 0), freedSuccess);
        Assert.Contains((name2, 0), freedSuccess);
        Assert.Contains((node3, 0), freedSuccess);
        Assert.Contains((name3, 0), freedSuccess);

        // Verify dot-boundary fix: evilgoogle.com is NOT falsely classified as Verified Infrastructure
        var evilGoogle = items.Single(i => i.Domain == "evilgoogle.com");
        Assert.NotEqual("Verified Infrastructure", evilGoogle.ThreatCategory);
        var github = items.Single(i => i.Domain == "api.github.com");
        Assert.Equal("Verified Infrastructure", github.ThreatCategory);

        // Case B: Mid-traversal exception STILL frees every single node & name buffer (zero leaks)
        var freedOnError = new List<(IntPtr Ptr, int FreeType)>();
        int callCount = 0;
        Assert.Throws<InvalidOperationException>(() =>
        {
            Win32DnsApi.EnumerateAndFreeDnsCache(
                node1,
                ptr => table[ptr],
                ptr => names[ptr],
                (ptr, ft) => freedOnError.Add((ptr, ft)),
                onItemAssessed: _ =>
                {
                    if (++callCount == 1) throw new InvalidOperationException("Simulated callback failure");
                });
        });

        Assert.Equal(6, freedOnError.Count);
        Assert.Contains((node1, 0), freedOnError);
        Assert.Contains((name1, 0), freedOnError);
        Assert.Contains((node2, 0), freedOnError);
        Assert.Contains((name2, 0), freedOnError);
        Assert.Contains((node3, 0), freedOnError);
        Assert.Contains((name3, 0), freedOnError);
    }
}
