using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static class Win32MemoryScannerApi
{
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint LIST_MODULES_ALL = 0x03;

    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_PRIVATE = 0x20000;
    private const uint MEM_MAPPED = 0x40000;
    private const uint MEM_IMAGE = 0x1000000;

    private const uint PAGE_EXECUTE = 0x10;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_EXECUTE_WRITECOPY = 0x80;
    private const uint PAGE_BASE_MASK = 0xFF;

    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nuint VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, nuint dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, nuint dwSize, out nuint lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint processAccess, bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetMappedFileName(IntPtr hProcess, IntPtr lpv, StringBuilder lpFilename, uint nSize);

    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumProcessModulesEx(
        IntPtr hProcess,
        [Out] IntPtr[] lphModule,
        uint cb,
        out uint lpcbNeeded,
        uint dwFilterFlag);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetModuleBaseName(IntPtr hProcess, IntPtr hModule, StringBuilder lpBaseName, uint nSize);

    public class MemoryThreatRecord
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; } = string.Empty;
        public string ExecutablePath { get; set; } = string.Empty;
        public string ThreatType { get; set; } = string.Empty; // "PROCESS_HOLLOWING", "UNBACKED_RWX_MEMORY", "MAPPED_UNBACKED_PE", "MODIFIED_IMAGE_RWX"
        public string BaseAddress { get; set; } = string.Empty;
        public long RegionSizeBytes { get; set; }
        public string Protection { get; set; } = string.Empty;
        public string Details { get; set; } = string.Empty;
        public string Severity { get; set; } = "Warning"; // "Critical" | "Warning"
        public DateTime DetectedAt { get; set; } = DateTime.UtcNow;
    }

    // Exact process base-name allowlist (NO substring Contains() matching that malware can bypass via naming)
    private static readonly HashSet<string> ExactKnownJitProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "dotnet", "vbcscompiler", "msbuild", "devenv", "code", "node", "chrome", "brave",
        "msedge", "msedgewebview2", "firefox", "opera", "vivaldi", "antigravity", "antigravity ide",
        "cursor", "windsurf", "java", "javaw", "discord", "slack", "spotify", "teams", "ms-teams",
        "steam", "steamwebhelper", "epicgameslauncher", "python", "python3", "pythonw", "powershell", "pwsh",
        "electron", "rider64", "idea64", "pycharm64", "goland64", "clion64", "webstorm64",
        "obsidian", "notion", "postman", "figma", "whatsapp", "telegram", "zoom",
        "wps", "et", "wpp", "wpsoffice", "wpscloudsvr",
        "vmmem", "vmware-vmx", "virtualboxvm", "qemu-system-x86_64", "chromium", "firefox-esr",
        "gnome-shell", "plasmashell", "kwin_wayland", "bun", "deno",
        "sysguard.backend", "explorer", "dwm", "svchost", "systemsettings", "searchhost"
    };

    // Known JIT / managed / script / GUI runtime modules legitimately loaded by signed apps
    private static readonly HashSet<string> KnownJitRuntimeModules = new(StringComparer.OrdinalIgnoreCase)
    {
        "clr.dll", "coreclr.dll", "clrjit.dll", "mscorwks.dll", "mscoreei.dll",
        "libcef.dll", "v8.dll", "node.dll", "msedge.dll", "chakra.dll", "jscript9.dll", "xul.dll", "webview2loader.dll",
        "qt5core.dll", "qt6core.dll", "qt5corekso.dll", "qt5qml.dll", "qt6qml.dll", "qt5webenginecore.dll", "qt6webenginecore.dll",
        "jvm.dll", "nvoglv64.dll", "nvoglv32.dll", "vulkan-1.dll"
    };

    // Cache of Authenticode trust checks per executable path (bounded via Win32SignatureApi cache)
    private static readonly ConcurrentDictionary<string, bool> _signedTrustCache = new(StringComparer.OrdinalIgnoreCase);

    public static bool IsKnownJitProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        string fileName = Path.GetFileName(processName.Trim());
        if (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            fileName = fileName[..^4];
        }
        return ExactKnownJitProcesses.Contains(fileName);
    }

    public static bool IsSuspiciousStagingPath(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string normalized = exePath.Replace('/', '\\');
        return normalized.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith(@"\tmp\", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith(@"\var\tmp\", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith(@"\dev\shm\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Identifies authentic Microsoft .NET CLR runtime DLLs mapped from Windows or Program Files\dotnet,
    /// which legitimately mark internal thunk pages PAGE_EXECUTE_READWRITE at startup.
    /// Rejects spoofed DLLs placed in user/temp directories.
    /// </summary>
    public static bool IsKnownClrRuntimeImagePath(string? mappedDevicePath)
    {
        if (string.IsNullOrWhiteSpace(mappedDevicePath)) return false;
        string normalized = mappedDevicePath.Replace('/', '\\');
        string fileName = Path.GetFileName(normalized);

        bool isClrDll =
            fileName.Equals("clr.dll", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("mscorwks.dll", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("coreclr.dll", StringComparison.OrdinalIgnoreCase);

        if (!isClrDll) return false;

        return normalized.Contains(@"\Windows\Microsoft.NET\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\Program Files\dotnet\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\Program Files (x86)\dotnet\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Validates both DOS 'MZ' magic AND PE 'PE\0\0' signature at e_lfanew to reduce false positives.
    /// </summary>
    public static bool HasValidPeHeader(ReadOnlySpan<byte> buffer, int validLength)
    {
        if (validLength < 64 || buffer.Length < 64) return false;
        if (buffer[0] != 0x4D || buffer[1] != 0x5A) return false; // 'MZ'

        int peOffset = BitConverter.ToInt32(buffer.Slice(0x3C, 4));
        if (peOffset < 0x40 || peOffset + 4 > validLength || peOffset + 4 > buffer.Length) return false;

        return buffer[peOffset] == (byte)'P' &&
               buffer[peOffset + 1] == (byte)'E' &&
               buffer[peOffset + 2] == 0 &&
               buffer[peOffset + 3] == 0;
    }

    private static bool IsAuthenticodeVerified(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return false;

        if (_signedTrustCache.TryGetValue(exePath, out bool cached))
        {
            return cached;
        }

        if (_signedTrustCache.Count > 1024)
        {
            _signedTrustCache.Clear();
        }

        var sig = Win32SignatureApi.VerifyFile(exePath);
        bool verified = sig.Status is "Verified_Microsoft" or "Verified_ThirdParty";
        _signedTrustCache[exePath] = verified;
        return verified;
    }

    private static bool HasLoadedJitRuntimeModule(IntPtr hProcess, string exePath)
    {
        // Fast check for Electron/Chromium app bundles (which embed V8 directly in the main .exe)
        if (!string.IsNullOrWhiteSpace(exePath))
        {
            try
            {
                string? dir = Path.GetDirectoryName(exePath);
                if (!string.IsNullOrEmpty(dir) &&
                    (File.Exists(Path.Combine(dir, "v8_context_snapshot.bin")) ||
                     (File.Exists(Path.Combine(dir, "icudtl.dat")) && File.Exists(Path.Combine(dir, "resources.pak")))))
                {
                    return true;
                }
            }
            catch { }
        }

        IntPtr[] modules = new IntPtr[512];
        if (!EnumProcessModulesEx(hProcess, modules, (uint)(modules.Length * IntPtr.Size), out uint bytesNeeded, LIST_MODULES_ALL))
        {
            return false;
        }

        int moduleCount = (int)Math.Min(modules.Length, bytesNeeded / (uint)IntPtr.Size);
        var nameBuf = new StringBuilder(260);
        for (int i = 0; i < moduleCount; i++)
        {
            nameBuf.Clear();
            if (GetModuleBaseName(hProcess, modules[i], nameBuf, (uint)nameBuf.Capacity) > 0)
            {
                string modName = nameBuf.ToString();
                if (KnownJitRuntimeModules.Contains(modName) ||
                    modName.EndsWith(".node", StringComparison.OrdinalIgnoreCase) ||
                    (modName.StartsWith("python3", StringComparison.OrdinalIgnoreCase) && modName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether unbacked non-PE MEM_PRIVATE RWX regions are expected JIT allocations
    /// rather than shellcode injection. Never used to suppress PE header (hollowing) detections.
    /// </summary>
    private static bool IsLegitimateJitProcess(IntPtr hProcess, string processName, string exePath)
    {
        bool suspiciousPath = IsSuspiciousStagingPath(exePath);

        // 1. Exact allowlisted JIT process name (if in a staging dir like Temp/Downloads, require valid signature)
        if (IsKnownJitProcessName(processName))
        {
            if (!suspiciousPath) return true;
            return IsAuthenticodeVerified(exePath);
        }

        // 2. Cryptographically signed binary actively hosting a verified JIT/managed/Qt/Electron/GPU runtime
        if (!string.IsNullOrWhiteSpace(exePath) && HasLoadedJitRuntimeModule(hProcess, exePath))
        {
            return IsAuthenticodeVerified(exePath);
        }

        return false;
    }

    private static string GetMappedModuleDevicePath(IntPtr hProcess, IntPtr baseAddress)
    {
        var sb = new StringBuilder(512);
        return GetMappedFileName(hProcess, baseAddress, sb, (uint)sb.Capacity) > 0
            ? sb.ToString()
            : string.Empty;
    }

    /// <summary>
    /// Scans a specific process virtual address space (full 128 TB x64 user VA) for:
    /// - MEM_PRIVATE committed executable regions with valid PE headers (PROCESS_HOLLOWING heuristic)
    /// - MEM_MAPPED committed executable regions with valid PE headers (MAPPED_UNBACKED_PE heuristic)
    /// - MEM_PRIVATE RWX regions in non-JIT processes (UNBACKED_RWX_MEMORY heuristic)
    /// - Runtime-modified MEM_IMAGE RWX regions indicating module stomping (MODIFIED_IMAGE_RWX heuristic)
    /// Limitation: RW-to-RX shellcode transitions without MZ/PE headers remain a known user-mode blind spot.
    /// </summary>
    public static List<MemoryThreatRecord> ScanProcessMemory(int pid, string processName)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxMemoryScannerApi.ScanProcessMemory(pid, processName);
        }

        var threats = new List<MemoryThreatRecord>();
        if (!OperatingSystem.IsWindows()) return threats;
        if (pid <= 4 || pid == Environment.ProcessId) return threats;

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (hProcess == IntPtr.Zero) return threats;

        try
        {
            const ulong maxAddress = 0x00007FFFFFFFFFFFUL; // Full 128 TB x64 user-mode address space
            ulong currentAddress = 0x10000UL;
            nuint structSize = (nuint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            string exePath = Win32ProcessApi.GetProcessExecutablePath(pid);

            byte[] headerBuffer = new byte[1024]; // Reused single buffer per process scan
            int rwxCount = 0;
            long rwxTotalBytes = 0;
            ulong firstRwxBase = 0;
            int imageRwxCount = 0;
            long imageRwxTotalBytes = 0;
            ulong firstImageRwxBase = 0;
            string firstImageRwxModule = string.Empty;

            while (currentAddress < maxAddress)
            {
                if (VirtualQueryEx(hProcess, (IntPtr)(long)currentAddress, out var mbi, structSize) == 0)
                {
                    break;
                }

                ulong regionSize = (ulong)mbi.RegionSize.ToInt64();
                if (regionSize == 0) regionSize = 4096;

                uint baseProtect = mbi.Protect & PAGE_BASE_MASK;
                uint allocBaseProtect = mbi.AllocationProtect & PAGE_BASE_MASK;
                bool isExecutable = (baseProtect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
                bool isRWX = baseProtect == PAGE_EXECUTE_READWRITE;

                if (mbi.State == MEM_COMMIT && isExecutable)
                {
                    if (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)
                    {
                        bool readOk = ReadProcessMemory(hProcess, mbi.BaseAddress, headerBuffer, (nuint)headerBuffer.Length, out nuint bytesRead);
                        bool hasPeHeader = readOk && HasValidPeHeader(headerBuffer, (int)Math.Min(bytesRead, (nuint)headerBuffer.Length));

                        if (hasPeHeader)
                        {
                            bool isPrivate = mbi.Type == MEM_PRIVATE;
                            threats.Add(new MemoryThreatRecord
                            {
                                Pid = pid,
                                ProcessName = processName,
                                ExecutablePath = exePath,
                                ThreatType = isPrivate ? "PROCESS_HOLLOWING" : "MAPPED_UNBACKED_PE",
                                BaseAddress = $"0x{mbi.BaseAddress.ToInt64():X16}",
                                RegionSizeBytes = (long)regionSize,
                                Protection = ProtectionToString(mbi.Protect),
                                Details = isPrivate
                                    ? $"Heuristic: Unbacked PE header ('MZ'+'PE') in committed MEM_PRIVATE executable region at 0x{mbi.BaseAddress.ToInt64():X16}. Requires operator inspection."
                                    : $"Heuristic: Executable PE header in MEM_MAPPED section at 0x{mbi.BaseAddress.ToInt64():X16} (possible section-mapped hollowing). Requires operator inspection.",
                                Severity = isPrivate ? "Critical" : "Warning"
                            });
                        }
                        else if (mbi.Type == MEM_PRIVATE && isRWX)
                        {
                            rwxCount++;
                            rwxTotalBytes += (long)regionSize;
                            if (firstRwxBase == 0)
                            {
                                firstRwxBase = (ulong)mbi.BaseAddress.ToInt64();
                            }
                        }
                    }
                    else if (mbi.Type == MEM_IMAGE && isRWX && allocBaseProtect != PAGE_EXECUTE_READWRITE)
                    {
                        // Ignore authentic Microsoft .NET CLR runtime DLLs (clr.dll / mscorwks.dll / coreclr.dll)
                        // which legitimately mark internal thunk pages RWX at runtime.
                        string mappedPath = GetMappedModuleDevicePath(hProcess, mbi.BaseAddress);
                        if (!IsKnownClrRuntimeImagePath(mappedPath))
                        {
                            imageRwxCount++;
                            imageRwxTotalBytes += (long)regionSize;
                            if (firstImageRwxBase == 0)
                            {
                                firstImageRwxBase = (ulong)mbi.BaseAddress.ToInt64();
                                firstImageRwxModule = string.IsNullOrEmpty(mappedPath) ? "unknown image" : Path.GetFileName(mappedPath);
                            }
                        }
                    }
                }

                ulong baseAddr = (ulong)mbi.BaseAddress.ToInt64();
                if (regionSize > maxAddress - baseAddr) break;
                ulong nextAddress = baseAddr + regionSize;
                if (nextAddress <= currentAddress) break;
                currentAddress = nextAddress;
            }

            // Lazy JIT/signature evaluation ONLY if candidate RWX regions were actually found
            bool isLegitJit = (rwxCount > 0 || imageRwxCount > 0) && IsLegitimateJitProcess(hProcess, processName, exePath);

            if (rwxCount > 0 && !isLegitJit)
            {
                threats.Add(new MemoryThreatRecord
                {
                    Pid = pid,
                    ProcessName = processName,
                    ExecutablePath = exePath,
                    ThreatType = "UNBACKED_RWX_MEMORY",
                    BaseAddress = $"0x{firstRwxBase:X16}",
                    RegionSizeBytes = rwxTotalBytes,
                    Protection = "PAGE_EXECUTE_READWRITE",
                    Details = $"Heuristic: {rwxCount} unbacked MEM_PRIVATE RWX region(s) totaling {Math.Max(1, rwxTotalBytes / 1024)} KB in non-JIT process. May indicate shellcode or packer — requires operator verification.",
                    Severity = "Warning"
                });
            }

            if (imageRwxCount > 0 && !isLegitJit)
            {
                threats.Add(new MemoryThreatRecord
                {
                    Pid = pid,
                    ProcessName = processName,
                    ExecutablePath = exePath,
                    ThreatType = "MODIFIED_IMAGE_RWX",
                    BaseAddress = $"0x{firstImageRwxBase:X16}",
                    RegionSizeBytes = imageRwxTotalBytes,
                    Protection = "PAGE_EXECUTE_READWRITE",
                    Details = $"Heuristic: {imageRwxCount} runtime-modified MEM_IMAGE region(s) totaling {Math.Max(1, imageRwxTotalBytes / 1024)} KB in '{firstImageRwxModule}' marked PAGE_EXECUTE_READWRITE (possible module stomping).",
                    Severity = "Warning"
                });
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[MemoryScanner] PID {pid} scan notice: {ex.Message}");
        }
        finally
        {
            CloseHandle(hProcess);
        }

        return threats;
    }

    /// <summary>
    /// Scans all running active processes for in-memory heuristic indicators.
    /// </summary>
    public static List<MemoryThreatRecord> ScanAllProcessesMemory()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxMemoryScannerApi.ScanAllProcessesMemory();
        }

        var allThreats = new List<MemoryThreatRecord>();
        if (!OperatingSystem.IsWindows()) return allThreats;
        var processes = Process.GetProcesses();

        foreach (var p in processes)
        {
            try
            {
                int pid = p.Id;
                string name = p.ProcessName;
                if (pid <= 4) continue;

                var threats = ScanProcessMemory(pid, name);
                if (threats.Count > 0)
                {
                    allThreats.AddRange(threats);
                }
            }
            catch { }
            finally
            {
                p.Dispose();
            }
        }

        return allThreats;
    }

    public static string ProtectionToString(uint protect)
    {
        uint baseProt = protect & PAGE_BASE_MASK;
        return baseProt switch
        {
            PAGE_EXECUTE => "PAGE_EXECUTE",
            PAGE_EXECUTE_READ => "PAGE_EXECUTE_READ",
            PAGE_EXECUTE_READWRITE => "PAGE_EXECUTE_READWRITE",
            PAGE_EXECUTE_WRITECOPY => "PAGE_EXECUTE_WRITECOPY",
            _ => $"0x{protect:X}"
        };
    }
}
