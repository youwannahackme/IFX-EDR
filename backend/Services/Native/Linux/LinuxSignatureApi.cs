using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux ELF binary integrity, distro package verification (dpkg / rpm / pacman),
/// shared-library process attribution, and detailed file inspection.
/// </summary>
public static class LinuxSignatureApi
{
    private sealed record CachedEntry(long FileLength, long LastWriteTicksUtc, Win32SignatureApi.SignatureInfo Info, long CachedAtTicks);
    private static readonly ConcurrentDictionary<string, CachedEntry> _cache = new(StringComparer.Ordinal);
    private const int MaxCacheEntries = 2048;

    private static readonly Lazy<string?> _dpkgPath = new(() => LinuxNetworkApi.FindExecutable("dpkg", "/usr/bin/dpkg", "/bin/dpkg"));
    private static readonly Lazy<string?> _rpmPath = new(() => LinuxNetworkApi.FindExecutable("rpm", "/usr/bin/rpm", "/bin/rpm"));
    private static readonly Lazy<string?> _pacmanPath = new(() => LinuxNetworkApi.FindExecutable("pacman", "/usr/bin/pacman"));

    // Fast in-memory Debian/Ubuntu/Kali dpkg file->package index loaded from /var/lib/dpkg/info/*.list
    // Avoids spawning hundreds of slow `dpkg -S` / `dpkg --verify` subprocesses during persistence scans.
    private static readonly Lazy<Dictionary<string, string>?> _dpkgFileOwnerIndex = new(BuildDpkgFileOwnerIndex);
    private static readonly ConcurrentDictionary<string, Dictionary<string, string>> _dpkgMd5Cache = new(StringComparer.Ordinal);

    private static Dictionary<string, string>? BuildDpkgFileOwnerIndex()
    {
        const string infoDir = "/var/lib/dpkg/info";
        if (!Directory.Exists(infoDir)) return null;

        try
        {
            var map = new Dictionary<string, string>(65536, StringComparer.Ordinal);
            foreach (string listFile in Directory.EnumerateFiles(infoDir, "*.list"))
            {
                string pkgName = Path.GetFileNameWithoutExtension(listFile);
                try
                {
                    foreach (string line in File.ReadLines(listFile))
                    {
                        if (line.Length > 1 && line[0] == '/')
                        {
                            map.TryAdd(line, pkgName);
                        }
                    }
                }
                catch { }
            }
            return map.Count > 0 ? map : null;
        }
        catch
        {
            return null;
        }
    }

    private static bool VerifyDpkgMd5Fast(string pkgName, string filePath, string realPath)
    {
        var md5Map = _dpkgMd5Cache.GetOrAdd(pkgName, static pkg =>
        {
            var dict = new Dictionary<string, string>(StringComparer.Ordinal);
            string md5File = $"/var/lib/dpkg/info/{pkg}.md5sums";
            if (!File.Exists(md5File)) return dict;
            try
            {
                foreach (string line in File.ReadLines(md5File))
                {
                    if (line.Length < 35) continue;
                    string hex = line[..32].Trim();
                    string relPath = line[32..].TrimStart();
                    if (!string.IsNullOrEmpty(relPath))
                    {
                        dict["/" + relPath.TrimStart('/')] = hex;
                    }
                }
            }
            catch { }
            return dict;
        });

        string? expectedMd5 = null;
        if (!md5Map.TryGetValue(filePath, out expectedMd5) &&
            !md5Map.TryGetValue(realPath, out expectedMd5))
        {
            // Merged-usr fallback (/usr/bin/foo <-> /bin/foo)
            if (filePath.StartsWith("/usr/", StringComparison.Ordinal))
                md5Map.TryGetValue(filePath[4..], out expectedMd5);
            else
                md5Map.TryGetValue("/usr" + filePath, out expectedMd5);
        }

        if (string.IsNullOrEmpty(expectedMd5)) return true;

        try
        {
            using var stream = new FileStream(realPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            string actualMd5 = Convert.ToHexString(MD5.HashData(stream)).ToLowerInvariant();
            return actualMd5.Equals(expectedMd5, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return true;
        }
    }

    public static void ClearCache() => _cache.Clear();

    public static string ExtractExecutablePath(string rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand)) return string.Empty;
        string trimmed = rawCommand.Trim();

        // Strip systemd ExecStart prefixes (-, @, +, !, !!)
        while (trimmed.Length > 0 && trimmed[0] is '-' or '@' or '+' or '!')
        {
            trimmed = trimmed[1..].TrimStart();
        }

        string candidate;
        if (trimmed.StartsWith('"'))
        {
            int endQuote = trimmed.IndexOf('"', 1);
            candidate = endQuote > 1 ? trimmed[1..endQuote] : trimmed.Trim('"');
        }
        else if (trimmed.StartsWith('\''))
        {
            int endQuote = trimmed.IndexOf('\'', 1);
            candidate = endQuote > 1 ? trimmed[1..endQuote] : trimmed.Trim('\'');
        }
        else
        {
            int spaceIdx = trimmed.IndexOfAny([' ', '\t']);
            candidate = spaceIdx > 0 ? trimmed[..spaceIdx] : trimmed;
        }

        if (candidate.StartsWith("~/", StringComparison.Ordinal))
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(home))
            {
                candidate = Path.Combine(home, candidate[2..]);
            }
        }

        if (File.Exists(candidate)) return candidate;

        // If bare command name (e.g. "python3"), resolve from PATH
        if (!candidate.Contains('/'))
        {
            string? resolved = LinuxNetworkApi.FindExecutable(
                candidate,
                $"/usr/bin/{candidate}",
                $"/bin/{candidate}",
                $"/usr/sbin/{candidate}",
                $"/sbin/{candidate}",
                $"/usr/local/bin/{candidate}");
            if (resolved != null) return resolved;
        }

        return candidate;
    }

    public static Win32SignatureApi.SignatureInfo VerifyFile(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return new Win32SignatureApi.SignatureInfo("File_Missing", "Path Unavailable", string.Empty, false);
        }

        string cleanPath = ExtractExecutablePath(rawPath);
        if (string.IsNullOrWhiteSpace(cleanPath) || !File.Exists(cleanPath))
        {
            _cache.TryRemove(cleanPath, out _);
            return new Win32SignatureApi.SignatureInfo("File_Missing", "File Missing / Orphaned", string.Empty, false);
        }

        long fileLength = -1;
        long lastWriteTicks = -1;
        try
        {
            var fi = new FileInfo(cleanPath);
            fileLength = fi.Length;
            lastWriteTicks = fi.LastWriteTimeUtc.Ticks;
        }
        catch { }

        if (fileLength >= 0 &&
            _cache.TryGetValue(cleanPath, out var cached) &&
            cached.FileLength == fileLength &&
            cached.LastWriteTicksUtc == lastWriteTicks)
        {
            return cached.Info;
        }

        string sha256 = ComputeSha256(cleanPath);
        var (status, signer) = VerifyDistroPackageOwnership(cleanPath);
        var info = new Win32SignatureApi.SignatureInfo(status, signer, sha256, true);

        if (fileLength >= 0)
        {
            if (_cache.Count > MaxCacheEntries)
            {
                foreach (var oldest in _cache.OrderBy(kv => kv.Value.CachedAtTicks).Take(_cache.Count - (MaxCacheEntries / 2)))
                {
                    _cache.TryRemove(oldest.Key, out _);
                }
            }
            _cache[cleanPath] = new CachedEntry(fileLength, lastWriteTicks, info, DateTime.UtcNow.Ticks);
        }

        return info;
    }

    public static Win32SignatureApi.DetailedFileVerification VerifyFileDetailed(string rawPath, bool bypassCache = true)
    {
        string cleanPath = ExtractExecutablePath(rawPath);
        if (string.IsNullOrWhiteSpace(cleanPath) || !File.Exists(cleanPath))
        {
            return new Win32SignatureApi.DetailedFileVerification(
                cleanPath, false, "File_Missing", "File Missing / Not Found on Disk", string.Empty,
                false, false, "Missing", "Unknown", 0, null,
                null, null, null, null, null,
                null, null, null, null,
                new List<string> { "Target file does not exist on disk (orphaned or deleted)." },
                new List<string>());
        }

        if (bypassCache)
        {
            _cache.TryRemove(cleanPath, out _);
        }

        var basic = VerifyFile(cleanPath);
        var (isElf, isSharedLib, arch, binaryType) = InspectBinaryHeader(cleanPath);

        long size = 0;
        DateTime? modified = null;
        bool isSuidOrSgid = false;
        bool isWorldWritable = false;

        try
        {
            var fi = new FileInfo(cleanPath);
            size = fi.Length;
            modified = fi.LastWriteTimeUtc;

            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                var mode = File.GetUnixFileMode(cleanPath);
                isSuidOrSgid = (mode & (UnixFileMode.SetUser | UnixFileMode.SetGroup)) != 0;
                isWorldWritable = (mode & UnixFileMode.OtherWrite) != 0;
            }
        }
        catch { }

        var risks = new List<string>();
        if (basic.Status == "Unsigned")
        {
            risks.Add(isSharedLib
                ? "Unpackaged shared object (.so) not owned by the OS package manager."
                : "Unpackaged binary/script not tracked by the OS package manager.");
        }
        else if (basic.Status == "Tampered")
        {
            risks.Add("CRITICAL: Distro package checksum mismatch — binary was modified after package installation!");
        }

        if (cleanPath.StartsWith("/tmp/", StringComparison.Ordinal) ||
            cleanPath.StartsWith("/var/tmp/", StringComparison.Ordinal) ||
            cleanPath.StartsWith("/dev/shm/", StringComparison.Ordinal))
        {
            risks.Add("Binary resides in a world-writable temporary or shared-memory directory.");
        }

        if (Path.GetFileName(cleanPath).StartsWith('.'))
        {
            risks.Add("Hidden dotfile executable/script name.");
        }

        if (isSuidOrSgid)
        {
            risks.Add("SUID/SGID privilege-escalation permission bit is set.");
        }

        if (isWorldWritable)
        {
            risks.Add("CRITICAL: World-writable file permissions allow arbitrary local tampering.");
        }

        var loadedBy = isSharedLib ? FindProcessesMappingFile(cleanPath) : new List<string>();

        return new Win32SignatureApi.DetailedFileVerification(
            cleanPath,
            true,
            basic.Status,
            basic.Signer,
            basic.Sha256,
            isElf,
            isSharedLib,
            binaryType,
            arch,
            size,
            modified,
            CompanyName: basic.Signer.StartsWith("Distro Package:", StringComparison.Ordinal) ? "Linux Distribution Package" : null,
            FileDescription: binaryType,
            ProductName: null,
            OriginalFilename: Path.GetFileName(cleanPath),
            FileVersion: null,
            CertSubject: null,
            CertIssuer: null,
            CertThumbprint: null,
            CertExpiresUtc: null,
            RiskFlags: risks,
            LoadedByProcesses: loadedBy);
    }

    public static (bool IsElf, bool IsSharedObject, string Architecture, string BinaryType) InspectBinaryHeader(string path)
    {
        try
        {
            byte[] header = new byte[64];
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            int read = fs.Read(header, 0, header.Length);
            return InspectElfHeaderBytes(header.AsSpan(0, read), path);
        }
        catch
        {
            return (false, false, "Unknown", "Unreadable");
        }
    }

    /// <summary>
    /// Pure ELF &amp; shebang script header inspector (unit-testable across all OS platforms).
    /// </summary>
    public static (bool IsElf, bool IsSharedObject, string Architecture, string BinaryType) InspectElfHeaderBytes(
        ReadOnlySpan<byte> header,
        string path)
    {
        if (header.Length >= 2 && header[0] == (byte)'#' && header[1] == (byte)'!')
        {
            return (false, false, "Script", "POSIX Script (#!)");
        }

        if (header.Length < 20 ||
            header[0] != 0x7F || header[1] != (byte)'E' || header[2] != (byte)'L' || header[3] != (byte)'F')
        {
            string ext = Path.GetExtension(path).TrimStart('.').ToUpperInvariant();
            return (false, false, "Non-ELF", string.IsNullOrEmpty(ext) ? "Data/Text" : ext);
        }

        byte eiClass = header[4]; // 1 = 32-bit, 2 = 64-bit
        byte eiData = header[5];  // 1 = little-endian, 2 = big-endian
        bool littleEndian = eiData != 2;

        ushort eType = ReadUInt16(header.Slice(16, 2), littleEndian);
        ushort eMachine = ReadUInt16(header.Slice(18, 2), littleEndian);

        string arch = eMachine switch
        {
            0x3E => "x64 (x86_64)",
            0xB7 => "ARM64 (AArch64)",
            0x03 => "x86 (32-bit)",
            0x28 => "ARM (32-bit)",
            0xF3 => eiClass == 2 ? "RISC-V 64" : "RISC-V 32",
            _ => $"ELF-Machine 0x{eMachine:X4}"
        };

        string fileName = Path.GetFileName(path);
        bool looksLikeSo = fileName.EndsWith(".so", StringComparison.OrdinalIgnoreCase) ||
                           fileName.Contains(".so.", StringComparison.OrdinalIgnoreCase);
        bool isKo = fileName.EndsWith(".ko", StringComparison.OrdinalIgnoreCase);

        // ET_DYN (3) is used for both shared objects (.so) and PIE executables; distinguish by filename
        bool isSharedObj = (eType == 3 && looksLikeSo);
        string binType = isKo
            ? "Linux Kernel Module (.ko)"
            : isSharedObj
                ? "ELF Shared Object (.so)"
                : eType switch
                {
                    1 => "ELF Relocatable Object",
                    2 => "ELF Executable",
                    3 => "ELF PIE Executable",
                    _ => $"ELF Binary (Type {eType})"
                };

        return (true, isSharedObj, arch, binType);
    }

    private static ushort ReadUInt16(ReadOnlySpan<byte> bytes, bool littleEndian)
    {
        return littleEndian
            ? (ushort)(bytes[0] | (bytes[1] << 8))
            : (ushort)((bytes[0] << 8) | bytes[1]);
    }

    private static (string Status, string Signer) VerifyDistroPackageOwnership(string filePath)
    {
        // Canonicalize symlinks (e.g. /bin -> /usr/bin on merged-usr distros)
        string realPath = filePath;
        try
        {
            var target = File.ResolveLinkTarget(filePath, returnFinalTarget: true);
            if (target != null && File.Exists(target.FullName))
            {
                realPath = target.FullName;
            }
        }
        catch { }

        // 1. Fast Debian / Ubuntu / Kali index (/var/lib/dpkg/info/*.list + *.md5sums — zero subprocesses)
        var dpkgIndex = _dpkgFileOwnerIndex.Value;
        if (dpkgIndex != null)
        {
            string? pkg = null;
            if (!dpkgIndex.TryGetValue(filePath, out pkg) &&
                !dpkgIndex.TryGetValue(realPath, out pkg))
            {
                // Handle merged-usr (/usr/bin/* <-> /bin/*, /usr/sbin/* <-> /sbin/*, /usr/lib/* <-> /lib/*)
                if (filePath.StartsWith("/usr/", StringComparison.Ordinal))
                    dpkgIndex.TryGetValue(filePath[4..], out pkg);
                else
                    dpkgIndex.TryGetValue("/usr" + filePath, out pkg);
            }

            if (!string.IsNullOrWhiteSpace(pkg))
            {
                bool intact = VerifyDpkgMd5Fast(pkg, filePath, realPath);
                string displayPkg = pkg.Split(':')[0];
                return intact
                    ? ("Verified_ThirdParty", $"Distro Package: {displayPkg}")
                    : ("Tampered", $"Modified Package File ({displayPkg})");
            }

            return ("Unsigned", "Unpackaged Binary");
        }

        // 1b. Fallback Debian / Ubuntu (dpkg CLI if /var/lib/dpkg/info is unreadable)
        if (_dpkgPath.Value != null)
        {
            string? pkg = QueryDpkgOwner(_dpkgPath.Value, filePath) ??
                          (realPath != filePath ? QueryDpkgOwner(_dpkgPath.Value, realPath) : null);
            if (!string.IsNullOrWhiteSpace(pkg))
            {
                bool intact = VerifyDpkgFileIntegrity(_dpkgPath.Value, pkg, filePath, realPath);
                return intact
                    ? ("Verified_ThirdParty", $"Distro Package: {pkg}")
                    : ("Tampered", $"Modified Package File ({pkg})");
            }
        }

        // 2. RHEL / Fedora / SUSE (rpm)
        if (_rpmPath.Value != null)
        {
            var q = RunShortTool(_rpmPath.Value, "-qf", "--qf", "%{NAME}-%{VERSION}", realPath);
            if (q.ExitCode == 0 && !string.IsNullOrWhiteSpace(q.StdOut))
            {
                string pkg = q.StdOut.Trim();
                var v = RunShortTool(_rpmPath.Value, "-Vf", realPath);
                // RPM reports '5' in column 2 when the digest differs
                bool digestMismatch = v.ExitCode != 0 && v.StdOut.Contains("..5", StringComparison.Ordinal);
                return digestMismatch
                    ? ("Tampered", $"Modified RPM File ({pkg})")
                    : ("Verified_ThirdParty", $"Distro Package: {pkg}");
            }
        }

        // 3. Arch Linux (pacman)
        if (_pacmanPath.Value != null)
        {
            var q = RunShortTool(_pacmanPath.Value, "-Qoq", realPath);
            if (q.ExitCode == 0 && !string.IsNullOrWhiteSpace(q.StdOut))
            {
                string pkg = q.StdOut.Trim();
                return ("Verified_ThirdParty", $"Distro Package: {pkg}");
            }
        }

        return ("Unsigned", "Unpackaged Binary");
    }

    private static string? QueryDpkgOwner(string dpkgPath, string targetPath)
    {
        var res = RunShortTool(dpkgPath, "-S", targetPath);
        if (res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut)) return null;
        string firstLine = res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries)[0];
        int colon = firstLine.IndexOf(':');
        return colon > 0 ? firstLine[..colon].Trim() : null;
    }

    private static bool VerifyDpkgFileIntegrity(string dpkgPath, string pkgName, string origPath, string realPath)
    {
        var res = RunShortTool(dpkgPath, "--verify", pkgName);
        if (res.ExitCode == 0 && string.IsNullOrWhiteSpace(res.StdOut)) return true;

        foreach (string line in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if ((line.Contains(origPath, StringComparison.Ordinal) || line.Contains(realPath, StringComparison.Ordinal)) &&
                line.Length > 2 && line[2] == '5')
            {
                return false;
            }
        }

        return true;
    }

    private static List<string> FindProcessesMappingFile(string sharedLibPath)
    {
        var matches = new List<string>();
        try
        {
            foreach (string procDir in Directory.EnumerateDirectories("/proc"))
            {
                if (matches.Count >= 15) break;
                string pidStr = Path.GetFileName(procDir);
                if (!int.TryParse(pidStr, out int pid)) continue;

                string mapsPath = Path.Combine(procDir, "maps");
                try
                {
                    if (!File.Exists(mapsPath)) continue;
                    foreach (string line in File.ReadLines(mapsPath))
                    {
                        if (line.Contains(sharedLibPath, StringComparison.Ordinal))
                        {
                            string comm = File.Exists(Path.Combine(procDir, "comm"))
                                ? File.ReadAllText(Path.Combine(procDir, "comm")).Trim()
                                : $"PID-{pid}";
                            matches.Add($"{comm} (PID {pid})");
                            break;
                        }
                    }
                }
                catch { }
            }
        }
        catch { }

        return matches;
    }

    private static string ComputeSha256(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch
        {
            return "Access_Denied";
        }
    }

    private static (int ExitCode, string StdOut) RunShortTool(string fileName, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (string a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc == null) return (-1, string.Empty);

            Task<string> outTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> errTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(2500))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (-1, string.Empty);
            }

            _ = errTask.GetAwaiter().GetResult();
            return (proc.ExitCode, outTask.GetAwaiter().GetResult());
        }
        catch
        {
            return (-1, string.Empty);
        }
    }
}
