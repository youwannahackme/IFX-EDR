using System;
using System.IO;
using System.Linq;
using SysGuard.Backend.Services.Native;
using Xunit;
using Xunit.Abstractions;

namespace SysGuard.Tests;

public class PersistenceScannerTests
{
    private readonly ITestOutputHelper _output;

    public PersistenceScannerTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public void ResolveNativeOrSystemPath_HandlesQuotedPathsWithArgs_ExtensionlessScmPaths_AndNativePrefixes()
    {
        // 1. Quoted path with spaces and trailing service arguments (must NOT leave unmatched quote)
        string quotedWithArgs = "\"C:\\Windows\\System32\\cmd.exe\" /c echo test";
        string resolvedQuoted = Win32PersistenceApi.ResolveNativeOrSystemPath(quotedWithArgs);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", resolvedQuoted, ignoreCase: true);
        Assert.True(File.Exists(resolvedQuoted));

        // 2. Quoted Program Files (x86) path with service flags (e.g. Brave / Edge / GoogleUpdater)
        string quotedProgramFiles = "\"C:\\Program Files (x86)\\BraveSoftware\\Update\\BraveUpdate.exe\" /svc";
        string resolvedPf = Win32PersistenceApi.ResolveNativeOrSystemPath(quotedProgramFiles);
        Assert.Equal(@"C:\Program Files (x86)\BraveSoftware\Update\BraveUpdate.exe", resolvedPf, ignoreCase: true);
        Assert.DoesNotContain("\"", resolvedPf);

        // 3. Extensionless SCM ImagePath (e.g. C:\Windows\System32\ibtsiva or C:\Windows\System32\cmd)
        string extensionless = @"C:\Windows\System32\cmd";
        string resolvedExtless = Win32PersistenceApi.ResolveNativeOrSystemPath(extensionless);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", resolvedExtless, ignoreCase: true);
        Assert.True(File.Exists(resolvedExtless));

        // 4. Native NT prefixes (\??\ and \SystemRoot\ and relative System32\)
        Assert.Equal(@"C:\Windows\System32\cmd.exe", Win32PersistenceApi.ResolveNativeOrSystemPath(@"\??\C:\Windows\System32\cmd.exe"), ignoreCase: true);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", Win32PersistenceApi.ResolveNativeOrSystemPath(@"\SystemRoot\System32\cmd.exe"), ignoreCase: true);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", Win32PersistenceApi.ResolveNativeOrSystemPath(@"System32\cmd.exe"), ignoreCase: true);
    }

    [Fact]
    public void GetAllPersistenceItems_LiveHostScan_EnumeratesScheduledTasksAndResolvesExistingServices()
    {
        Win32PersistenceApi.InvalidateCache();
        var items = Win32PersistenceApi.GetAllPersistenceItems(includeAllWindowsTasks: false, forceRefresh: true);

        var byCat = items.GroupBy(i => i.Category).ToDictionary(g => g.Key, g => g.Count());
        var orphaned = items.Where(i => i.SignatureStatus == "File_Missing").ToList();
        var unsigned = items.Where(i => i.SignatureStatus is "Unsigned" or "Untrusted_Root" or "Tampered").ToList();

        _output.WriteLine($"Total persistence items: {items.Count}");
        foreach (var kv in byCat)
            _output.WriteLine($"  {kv.Key}: {kv.Value}");
        _output.WriteLine($"Orphaned (File_Missing): {orphaned.Count}");
        foreach (var o in orphaned)
            _output.WriteLine($"  ORPHANED: [{o.Category}] {o.Name} | Cmd={o.Command} | Target={o.TargetPath}");
        _output.WriteLine($"Unsigned/Risky: {unsigned.Count}");
        foreach (var u in unsigned)
            _output.WriteLine($"  RISKY: [{u.Category}] {u.Name} | Status={u.SignatureStatus} | Target={u.TargetPath}");

        Assert.NotEmpty(items);

        // No item whose resolved target actually exists on disk should ever be marked File_Missing
        foreach (var o in orphaned)
        {
            Assert.False(File.Exists(o.TargetPath), $"False File_Missing for existing file: {o.Name} -> {o.TargetPath}");
        }
    }

    [Fact]
    public void ValidateServiceDeleteTarget_AllowsOrphanedOrThirdPartyService_AndBlocksCoreAndInjection()
    {
        if (!OperatingSystem.IsWindows()) return;

        // Orphaned / 3rd-party service is allowed cleanly
        var orphanedReq = new Win32PersistenceApi.DeletePersistenceRequest(
            "DllExtension",
            @"HKLM\SYSTEM\CurrentControlSet\Services\mbamchameleon",
            "Service: mbamchameleon",
            @"C:\Windows\System32\Drivers\MbamChameleon.sys");
        Assert.True(Win32PersistenceApi.ValidateServiceDeleteTarget(orphanedReq, out string svcName, out string err), err);
        Assert.Equal("mbamchameleon", svcName);

        // Protected core Windows services remain strictly refused
        foreach (string core in new[] { "EventLog", "WinDefend", "Tcpip", "Schedule", "RpcSs" })
        {
            var coreReq = new Win32PersistenceApi.DeletePersistenceRequest(
                "DllExtension",
                $@"HKLM\SYSTEM\CurrentControlSet\Services\{core}",
                $"Service: {core}",
                "");
            Assert.False(Win32PersistenceApi.ValidateServiceDeleteTarget(coreReq, out _, out string coreErr));
            Assert.Contains("Refused", coreErr);
        }

        // Injection / traversal / name mismatch are strictly refused
        var badReq1 = new Win32PersistenceApi.DeletePersistenceRequest(
            "DllExtension",
            @"HKLM\SYSTEM\CurrentControlSet\Services\foo & calc.exe",
            "Service: foo & calc.exe",
            "");
        Assert.False(Win32PersistenceApi.ValidateServiceDeleteTarget(badReq1, out _, out _));

        var badReq2 = new Win32PersistenceApi.DeletePersistenceRequest(
            "DllExtension",
            @"HKLM\SYSTEM\CurrentControlSet\Services\mbamchameleon",
            "Service: other_service",
            "");
        Assert.False(Win32PersistenceApi.ValidateServiceDeleteTarget(badReq2, out _, out _));
    }
}
