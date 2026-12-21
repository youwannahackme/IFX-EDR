using System;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using SysGuard.Backend.Services.Native;
using Xunit;

namespace SysGuard.Tests;

public class MemoryScannerTests
{
    private const uint PROCESS_VM_OPERATION = 0x0008;
    private const uint PROCESS_VM_WRITE = 0x0020;
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;

    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_RESERVE = 0x2000;
    private const uint MEM_IMAGE = 0x1000000;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_BASE_MASK = 0xFF;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, nuint dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, nuint nSize, out nuint lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, nuint nSize, out nuint lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualProtectEx(IntPtr hProcess, IntPtr lpAddress, nuint dwSize, uint flNewProtect, out uint lpflOldProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nuint VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out Win32MemoryScannerApi.MEMORY_BASIC_INFORMATION lpBuffer, nuint dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    private static Process SpawnBenignNativeTarget()
    {
        var psi = new ProcessStartInfo
        {
            FileName = @"C:\Windows\System32\PING.EXE",
            Arguments = "-n 30 127.0.0.1",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start benign native target process.");
        // Give the native image a brief moment to initialize its loader & modules
        System.Threading.Thread.Sleep(250);
        return proc;
    }

    private static void SafeKill(Process proc)
    {
        try
        {
            if (!proc.HasExited) proc.Kill(entireProcessTree: true);
        }
        catch { }
        finally
        {
            proc.Dispose();
        }
    }

    [Fact]
    public void ScanProcessMemory_CleanNativeProcess_ReportsZeroThreats()
    {
        var proc = SpawnBenignNativeTarget();
        try
        {
            var threats = Win32MemoryScannerApi.ScanProcessMemory(proc.Id, proc.ProcessName);
            Assert.Empty(threats);
        }
        finally
        {
            SafeKill(proc);
        }
    }

    [Fact]
    public void ScanProcessMemory_RealUnbackedRwxInjection_DetectsExactAddressAndSize()
    {
        var proc = SpawnBenignNativeTarget();
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, proc.Id);
            Assert.NotEqual(IntPtr.Zero, hProc);

            IntPtr remoteMem = VirtualAllocEx(hProc, IntPtr.Zero, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            Assert.NotEqual(IntPtr.Zero, remoteMem);

            // Write benign NOP bytes (0x90) — never executed
            byte[] nopPayload = Enumerable.Repeat((byte)0x90, 64).ToArray();
            Assert.True(WriteProcessMemory(hProc, remoteMem, nopPayload, (nuint)nopPayload.Length, out _));

            var threats = Win32MemoryScannerApi.ScanProcessMemory(proc.Id, proc.ProcessName);
            var rwx = Assert.Single(threats, t => t.ThreatType == "UNBACKED_RWX_MEMORY");
            Assert.Equal($"0x{remoteMem.ToInt64():X16}", rwx.BaseAddress);
            Assert.Equal(4096, rwx.RegionSizeBytes);
            Assert.Equal("PAGE_EXECUTE_READWRITE", rwx.Protection);
            Assert.Equal("Warning", rwx.Severity);
        }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
            SafeKill(proc);
        }
    }

    [Fact]
    public void ScanProcessMemory_RealProcessHollowingPeHeader_DetectsCriticalHollowing()
    {
        var proc = SpawnBenignNativeTarget();
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, proc.Id);
            Assert.NotEqual(IntPtr.Zero, hProc);

            IntPtr remoteMem = VirtualAllocEx(hProc, IntPtr.Zero, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            Assert.NotEqual(IntPtr.Zero, remoteMem);

            byte[] syntheticPe = new byte[512];
            syntheticPe[0] = (byte)'M';
            syntheticPe[1] = (byte)'Z';
            BitConverter.GetBytes(0x80).CopyTo(syntheticPe, 0x3C);
            syntheticPe[0x80] = (byte)'P';
            syntheticPe[0x81] = (byte)'E';
            syntheticPe[0x82] = 0;
            syntheticPe[0x83] = 0;

            Assert.True(WriteProcessMemory(hProc, remoteMem, syntheticPe, (nuint)syntheticPe.Length, out _));

            var threats = Win32MemoryScannerApi.ScanProcessMemory(proc.Id, proc.ProcessName);
            var hollow = Assert.Single(threats, t => t.ThreatType == "PROCESS_HOLLOWING");
            Assert.Equal("Critical", hollow.Severity);
            Assert.Equal($"0x{remoteMem.ToInt64():X16}", hollow.BaseAddress);
            Assert.Equal(4096, hollow.RegionSizeBytes);
            Assert.DoesNotContain(threats, t => t.ThreatType == "UNBACKED_RWX_MEMORY");
        }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
            SafeKill(proc);
        }
    }

    [Fact]
    public void ScanProcessMemory_RealModuleStomping_DetectsModifiedImageRwxWithRealSizeAndModuleName()
    {
        var proc = SpawnBenignNativeTarget();
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, proc.Id);
            Assert.NotEqual(IntPtr.Zero, hProc);

            // Locate the target process's main executable MEM_IMAGE RX code section
            IntPtr mainModBase = proc.MainModule!.BaseAddress;
            nuint structSize = (nuint)Marshal.SizeOf<Win32MemoryScannerApi.MEMORY_BASIC_INFORMATION>();
            IntPtr codePage = IntPtr.Zero;
            ulong scan = (ulong)mainModBase.ToInt64();
            ulong limit = scan + (ulong)proc.MainModule.ModuleMemorySize;

            while (scan < limit)
            {
                if (VirtualQueryEx(hProc, (IntPtr)(long)scan, out var mbi, structSize) == 0) break;
                uint baseProt = mbi.Protect & PAGE_BASE_MASK;
                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && baseProt == PAGE_EXECUTE_READ)
                {
                    codePage = mbi.BaseAddress;
                    break;
                }
                ulong sz = (ulong)mbi.RegionSize.ToInt64();
                if (sz == 0) break;
                scan = (ulong)mbi.BaseAddress.ToInt64() + sz;
            }

            Assert.NotEqual(IntPtr.Zero, codePage);
            Assert.True(VirtualProtectEx(hProc, codePage, 4096, PAGE_EXECUTE_READWRITE, out uint oldProt));
            Assert.Equal(PAGE_EXECUTE_READ, oldProt & PAGE_BASE_MASK);

            // Trigger Windows Copy-on-Write on the MEM_IMAGE code page (real module stomping)
            // by writing back the existing byte so the process remains alive during the scan.
            byte[] existingByte = new byte[1];
            Assert.True(ReadProcessMemory(hProc, codePage, existingByte, 1, out _));
            Assert.True(WriteProcessMemory(hProc, codePage, existingByte, 1, out _));

            var threats = Win32MemoryScannerApi.ScanProcessMemory(proc.Id, proc.ProcessName);
            var stomped = Assert.Single(threats, t => t.ThreatType == "MODIFIED_IMAGE_RWX");
            Assert.Equal($"0x{codePage.ToInt64():X16}", stomped.BaseAddress);
            Assert.True(stomped.RegionSizeBytes >= 4096, $"Expected non-zero RegionSizeBytes, got {stomped.RegionSizeBytes}");
            Assert.Contains("PING.EXE", stomped.Details, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
            SafeKill(proc);
        }
    }

    [Fact]
    public void ClrRuntimeAndStagingHelpers_RejectSpoofingAttempts()
    {
        Assert.True(Win32MemoryScannerApi.IsKnownClrRuntimeImagePath(@"\Device\HarddiskVolume9\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll"));
        Assert.True(Win32MemoryScannerApi.IsKnownClrRuntimeImagePath(@"\Device\HarddiskVolume3\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.0\coreclr.dll"));

        // Spoofed CLR DLL outside Windows/dotnet or non-CLR system DLLs must NOT be exempted
        Assert.False(Win32MemoryScannerApi.IsKnownClrRuntimeImagePath(@"\Device\HarddiskVolume3\Users\Public\clr.dll"));
        Assert.False(Win32MemoryScannerApi.IsKnownClrRuntimeImagePath(@"\Device\HarddiskVolume3\Windows\System32\ntdll.dll"));

        Assert.True(Win32MemoryScannerApi.IsSuspiciousStagingPath(@"C:\Users\Alice\AppData\Local\Temp\chrome.exe"));
        Assert.True(Win32MemoryScannerApi.IsSuspiciousStagingPath(@"C:\Users\Public\dotnet.exe"));
        Assert.False(Win32MemoryScannerApi.IsSuspiciousStagingPath(@"C:\Program Files\CONEXANT\Flow\Flow.exe"));
    }
}
