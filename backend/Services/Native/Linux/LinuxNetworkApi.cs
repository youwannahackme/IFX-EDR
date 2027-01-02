using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux /proc/net/* socket enumerator, ss -K TCP connection terminator,
/// and systemd-resolved / hosts DNS cache inspector.
/// </summary>
public static partial class LinuxNetworkApi
{
    public static List<Win32NetworkApi.SocketConnection> GetAllActiveConnections(
        Dictionary<int, string> pidToNameMap,
        Dictionary<int, string>? pidToPathMap = null)
    {
        var connections = new List<Win32NetworkApi.SocketConnection>();
        var inodeToPid = BuildSocketInodeToPidMap();

        TryReadProcNet("/proc/net/tcp", "TCP", isIpv6: false, inodeToPid, pidToNameMap, pidToPathMap, connections);
        TryReadProcNet("/proc/net/tcp6", "TCP", isIpv6: true, inodeToPid, pidToNameMap, pidToPathMap, connections);
        TryReadProcNet("/proc/net/udp", "UDP", isIpv6: false, inodeToPid, pidToNameMap, pidToPathMap, connections);
        TryReadProcNet("/proc/net/udp6", "UDP", isIpv6: true, inodeToPid, pidToNameMap, pidToPathMap, connections);

        return connections;
    }

    private static void TryReadProcNet(
        string procPath,
        string protocol,
        bool isIpv6,
        Dictionary<ulong, int> inodeToPid,
        Dictionary<int, string> pidToNameMap,
        Dictionary<int, string>? pidToPathMap,
        List<Win32NetworkApi.SocketConnection> output)
    {
        try
        {
            if (!File.Exists(procPath)) return;
            var parsed = ParseProcNetLines(
                File.ReadLines(procPath),
                protocol,
                isIpv6,
                inodeToPid,
                pidToNameMap,
                pidToPathMap);
            output.AddRange(parsed);
        }
        catch { }
    }

    /// <summary>
    /// Scans /proc/&lt;pid&gt;/fd symlinks to map socket:[inode] -&gt; owning PID.
    /// </summary>
    public static Dictionary<ulong, int> BuildSocketInodeToPidMap()
    {
        var map = new Dictionary<ulong, int>();
        try
        {
            foreach (string procDir in Directory.EnumerateDirectories("/proc"))
            {
                string dirName = Path.GetFileName(procDir);
                if (!int.TryParse(dirName, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
                    continue;

                string fdDir = Path.Combine(procDir, "fd");
                try
                {
                    if (!Directory.Exists(fdDir)) continue;
                    foreach (string fdPath in Directory.EnumerateFileSystemEntries(fdDir))
                    {
                        try
                        {
                            var target = File.ResolveLinkTarget(fdPath, returnFinalTarget: false);
                            string? linkText = target?.Name;
                            // ResolveLinkTarget returns FullName on relative targets; inspect LinkTarget via FileInfo
                            var fi = new FileInfo(fdPath);
                            linkText = fi.LinkTarget ?? linkText;
                            if (string.IsNullOrEmpty(linkText)) continue;

                            if (linkText.StartsWith("socket:[", StringComparison.Ordinal) && linkText.EndsWith(']'))
                            {
                                string inodeStr = linkText["socket:[".Length..^1];
                                if (ulong.TryParse(inodeStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong inode))
                                {
                                    map.TryAdd(inode, pid);
                                }
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }
        catch { }

        return map;
    }

    /// <summary>
    /// Pure parser for Linux /proc/net/{tcp,tcp6,udp,udp6} tables.
    /// </summary>
    public static List<Win32NetworkApi.SocketConnection> ParseProcNetLines(
        IEnumerable<string> lines,
        string protocol,
        bool isIpv6,
        Dictionary<ulong, int> inodeToPid,
        Dictionary<int, string> pidToNameMap,
        Dictionary<int, string>? pidToPathMap = null)
    {
        var list = new List<Win32NetworkApi.SocketConnection>();
        bool first = true;

        foreach (string rawLine in lines)
        {
            if (first)
            {
                first = false;
                if (rawLine.Contains("local_address", StringComparison.OrdinalIgnoreCase)) continue;
            }

            string[] cols = rawLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            // sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
            if (cols.Length < 10) continue;

            if (!TryParseProcEndpoint(cols[1], isIpv6, out var localIp, out int localPort) || localIp == null)
                continue;
            if (!TryParseProcEndpoint(cols[2], isIpv6, out var remoteIp, out int remotePort) || remoteIp == null)
                continue;

            int pid = 0;
            if (ulong.TryParse(cols[9], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong inode) && inode > 0)
            {
                inodeToPid.TryGetValue(inode, out pid);
            }

            pidToNameMap.TryGetValue(pid, out string? procName);
            string? exePath = null;
            pidToPathMap?.TryGetValue(pid, out exePath);

            bool isZeroRemote = (isIpv6 ? remoteIp.Equals(IPAddress.IPv6Any) : remoteIp.Equals(IPAddress.Any)) && remotePort == 0;
            string localStr = isIpv6 ? $"[{localIp}]:{localPort}" : $"{localIp}:{localPort}";
            string remoteStr = protocol == "UDP" || isZeroRemote
                ? "*:*"
                : (isIpv6 ? $"[{remoteIp}]:{remotePort}" : $"{remoteIp}:{remotePort}");

            string stateStr = protocol == "UDP" ? "N/A" : MapLinuxTcpState(cols[3]);

            var conn = new Win32NetworkApi.SocketConnection
            {
                Protocol = protocol,
                AddressFamily = isIpv6 ? "IPv6" : "IPv4",
                LocalEndpoint = localStr,
                RemoteEndpoint = remoteStr,
                State = stateStr,
                Pid = pid,
                ProcessName = procName ?? (pid > 0 ? $"PID-{pid}" : "Unknown"),
                ExecutablePath = exePath
            };

            Win32NetworkApi.FlagSuspiciousSocket(conn);
            list.Add(conn);
        }

        return list;
    }

    public static bool TryParseProcEndpoint(string hexEndpoint, bool isIpv6, out IPAddress? ip, out int port)
    {
        ip = null;
        port = 0;
        int colon = hexEndpoint.IndexOf(':');
        if (colon <= 0 || colon >= hexEndpoint.Length - 1) return false;

        string ipHex = hexEndpoint[..colon];
        string portHex = hexEndpoint[(colon + 1)..];
        if (!int.TryParse(portHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out port))
            return false;

        if (!isIpv6)
        {
            if (ipHex.Length != 8 || !uint.TryParse(ipHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint raw))
                return false;
            ip = new IPAddress(BitConverter.GetBytes(raw));
            return true;
        }

        if (ipHex.Length != 32) return false;
        byte[] bytes = new byte[16];
        for (int word = 0; word < 4; word++)
        {
            string chunk = ipHex.Substring(word * 8, 8);
            if (!uint.TryParse(chunk, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint w))
                return false;
            byte[] wordBytes = BitConverter.GetBytes(w);
            Buffer.BlockCopy(wordBytes, 0, bytes, word * 4, 4);
        }
        ip = new IPAddress(bytes);
        return true;
    }

    public static string MapLinuxTcpState(string hexState)
    {
        return hexState.ToUpperInvariant() switch
        {
            "01" => "ESTABLISHED",
            "02" => "SYN_SENT",
            "03" => "SYN_RCVD",
            "04" => "FIN_WAIT1",
            "05" => "FIN_WAIT2",
            "06" => "TIME_WAIT",
            "07" => "CLOSED",
            "08" => "CLOSE_WAIT",
            "09" => "LAST_ACK",
            "0A" => "LISTENING",
            "0B" => "CLOSING",
            _ => $"STATE_{hexState}"
        };
    }

    /// <summary>
    /// Terminates an active IPv4 or IPv6 TCP socket on Linux via iproute2 `ss -K` (kernel SOCK_DESTROY).
    /// Requires root or CAP_NET_ADMIN.
    /// </summary>
    public static bool CloseTcpConnection(string localEndpoint, string remoteEndpoint, out string error)
    {
        error = string.Empty;
        try
        {
            if (!IPEndPoint.TryParse(localEndpoint, out var localEp) || !IPEndPoint.TryParse(remoteEndpoint, out var remoteEp))
            {
                error = "Invalid IP endpoint format (expected IP:Port).";
                return false;
            }

            string? ssPath = FindExecutable("ss", "/usr/sbin/ss", "/sbin/ss", "/usr/bin/ss", "/bin/ss");
            if (ssPath == null)
            {
                error = "iproute2 'ss' utility not found; install iproute2 to terminate TCP connections on Linux.";
                return false;
            }

            string localAddrArg = localEp.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{localEp.Address}]"
                : localEp.Address.ToString();
            string remoteAddrArg = remoteEp.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{remoteEp.Address}]"
                : remoteEp.Address.ToString();

            var psi = new ProcessStartInfo
            {
                FileName = ssPath,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-K");
            psi.ArgumentList.Add("src");
            psi.ArgumentList.Add(localAddrArg);
            psi.ArgumentList.Add("sport");
            psi.ArgumentList.Add("=");
            psi.ArgumentList.Add(localEp.Port.ToString(CultureInfo.InvariantCulture));
            psi.ArgumentList.Add("dst");
            psi.ArgumentList.Add(remoteAddrArg);
            psi.ArgumentList.Add("dport");
            psi.ArgumentList.Add("=");
            psi.ArgumentList.Add(remoteEp.Port.ToString(CultureInfo.InvariantCulture));

            using var proc = Process.Start(psi);
            if (proc == null)
            {
                error = "Failed to launch 'ss' process.";
                return false;
            }

            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            if (!proc.WaitForExit(4000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                error = "ss -K timed out after 4000ms.";
                return false;
            }

            if (proc.ExitCode == 0) return true;

            error = string.IsNullOrWhiteSpace(stderr)
                ? (string.IsNullOrWhiteSpace(stdout) ? $"ss -K failed (exit {proc.ExitCode}; requires root or CAP_NET_ADMIN)." : stdout.Trim())
                : stderr.Trim();
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Reads active DNS cache entries from systemd-resolved (`resolvectl show-cache`) when available,
    /// supplemented by non-loopback entries from /etc/hosts, and scores them via Win32DnsApi.AssessDomain.
    /// </summary>
    public static List<Win32DnsApi.DnsQueryItem> GetActiveDnsCache()
    {
        var list = new List<Win32DnsApi.DnsQueryItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            string? resolvectl = FindExecutable("resolvectl", "/usr/bin/resolvectl", "/bin/resolvectl");
            if (resolvectl != null)
            {
                var psi = new ProcessStartInfo
                {
                    FileName = resolvectl,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                psi.ArgumentList.Add("show-cache");

                using var proc = Process.Start(psi);
                if (proc != null)
                {
                    string stdout = proc.StandardOutput.ReadToEnd();
                    proc.WaitForExit(3000);
                    if (proc.ExitCode == 0 && !string.IsNullOrWhiteSpace(stdout))
                    {
                        foreach (var item in ParseResolvectlShowCache(stdout, seen))
                        {
                            list.Add(item);
                        }
                    }
                }
            }
        }
        catch { }

        // Supplement with /etc/hosts custom entries (catches hosts-file hijacking/redirection too)
        try
        {
            if (File.Exists("/etc/hosts"))
            {
                foreach (string rawLine in File.ReadLines("/etc/hosts"))
                {
                    string line = rawLine.Split('#')[0].Trim();
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    string[] tokens = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                    if (tokens.Length < 2) continue;

                    ushort rrType = tokens[0].Contains(':') ? (ushort)28 : (ushort)1;
                    for (int i = 1; i < tokens.Length; i++)
                    {
                        string domain = tokens[i].Trim().TrimEnd('.').ToLowerInvariant();
                        if (domain is "localhost" or "localhost.localdomain" or "ip6-localhost" or "ip6-loopback" or "ip6-allnodes" or "ip6-allrouters")
                            continue;
                        if (domain.Contains('.') && seen.Add(domain))
                        {
                            list.Add(Win32DnsApi.AssessDomain(domain, rrType));
                        }
                    }
                }
            }
        }
        catch { }

        return list.OrderByDescending(d => d.ThreatAssessment != "Safe")
                   .ThenBy(d => d.Domain)
                   .ToList();
    }

    public static List<Win32DnsApi.DnsQueryItem> ParseResolvectlShowCache(string output, HashSet<string>? seen = null)
    {
        seen ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<Win32DnsApi.DnsQueryItem>();

        foreach (string rawLine in output.Split('\n'))
        {
            var m = ResolvectlRecordRegex().Match(rawLine);
            if (!m.Success) continue;

            string domain = m.Groups[1].Value.Trim().TrimEnd('.').ToLowerInvariant();
            string rrTypeStr = m.Groups[2].Value.ToUpperInvariant();
            if (!domain.Contains('.') || !seen.Add(domain)) continue;

            ushort rawType = rrTypeStr switch
            {
                "A" => 1,
                "AAAA" => 28,
                "CNAME" => 5,
                "MX" => 15,
                "TXT" => 16,
                "PTR" => 12,
                "NS" => 2,
                "SRV" => 33,
                _ => 1
            };

            items.Add(Win32DnsApi.AssessDomain(domain, rawType));
        }

        return items;
    }

    internal static string? FindExecutable(string name, params string[] knownPaths)
    {
        foreach (string path in knownPaths)
        {
            if (File.Exists(path)) return path;
        }

        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv))
        {
            foreach (string dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                string candidate = Path.Combine(dir, name);
                if (File.Exists(candidate)) return candidate;
            }
        }

        return null;
    }

    [GeneratedRegex(@"^\s*([A-Za-z0-9_.\-]+\.[A-Za-z]{2,})\.?\s+IN\s+(A|AAAA|CNAME|MX|TXT|PTR|NS|SRV)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ResolvectlRecordRegex();
}
