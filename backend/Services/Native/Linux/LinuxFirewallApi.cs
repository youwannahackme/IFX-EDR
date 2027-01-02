using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux host firewall controller using nftables (table inet sysguard) with automatic
/// iptables / ip6tables fallback. Every managed rule carries the SysGuard ruleName comment
/// for deterministic removal and rollback.
/// </summary>
public static partial class LinuxFirewallApi
{
    private const string NftTable = "sysguard";

    public static bool BlockRemoteIp(IPAddress parsedIp, string ruleName, out string error)
    {
        error = string.Empty;
        string canonicalIp = parsedIp.ToString();
        bool isIpv6 = parsedIp.AddressFamily == AddressFamily.InterNetworkV6;

        string? nftPath = LinuxNetworkApi.FindExecutable("nft", "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft");
        if (nftPath != null)
        {
            return BlockIpWithNft(nftPath, canonicalIp, isIpv6, ruleName, out error);
        }

        string iptBin = isIpv6 ? "ip6tables" : "iptables";
        string? iptPath = LinuxNetworkApi.FindExecutable(iptBin, $"/usr/sbin/{iptBin}", $"/sbin/{iptBin}", $"/usr/bin/{iptBin}");
        if (iptPath != null)
        {
            return BlockIpWithIptables(iptPath, canonicalIp, ruleName, out error);
        }

        error = "Neither 'nft' (nftables) nor 'iptables' was found on this Linux host.";
        return false;
    }

    public static bool BlockExecutable(string canonicalPath, out string ruleName, out string error)
    {
        ruleName = string.Empty;
        error = $"Linux netfilter (nftables/iptables) filters by IP/port/cgroup rather than binary path ('{Path.GetFileName(canonicalPath)}'). Block the target's remote IP address or suspend/kill the process instead.";
        return false;
    }

    public static bool RemoveRule(string ruleName, out string error)
    {
        error = string.Empty;
        bool removedAny = false;
        var errors = new List<string>();

        string? nftPath = LinuxNetworkApi.FindExecutable("nft", "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft");
        if (nftPath != null)
        {
            if (RemoveRulesFromNft(nftPath, ruleName, out string nftErr))
            {
                removedAny = true;
            }
            else if (!string.IsNullOrWhiteSpace(nftErr))
            {
                errors.Add(nftErr);
            }
        }

        foreach (string iptBin in new[] { "iptables", "ip6tables" })
        {
            string? iptPath = LinuxNetworkApi.FindExecutable(iptBin, $"/usr/sbin/{iptBin}", $"/sbin/{iptBin}", $"/usr/bin/{iptBin}");
            if (iptPath != null && RemoveRulesFromIptables(iptPath, ruleName))
            {
                removedAny = true;
            }
        }

        if (!removedAny && errors.Count > 0)
        {
            error = string.Join(" | ", errors);
            return false;
        }

        return removedAny;
    }

    private static bool EnsureNftTableAndChains(string nftPath, out string error)
    {
        error = string.Empty;

        var tableRes = RunTool(nftPath, "add", "table", "inet", NftTable);
        if (!tableRes.Success)
        {
            error = $"nft add table failed (ensure root or CAP_NET_ADMIN): {tableRes.Output}";
            return false;
        }

        var outChain = RunTool(nftPath, "add", "chain", "inet", NftTable, "output", "{ type filter hook output priority 0; policy accept; }");
        if (!outChain.Success)
        {
            error = $"nft add output chain failed: {outChain.Output}";
            return false;
        }

        var inChain = RunTool(nftPath, "add", "chain", "inet", NftTable, "input", "{ type filter hook input priority 0; policy accept; }");
        if (!inChain.Success)
        {
            error = $"nft add input chain failed: {inChain.Output}";
            return false;
        }

        return true;
    }

    private static bool BlockIpWithNft(string nftPath, string ip, bool isIpv6, string ruleName, out string error)
    {
        if (!EnsureNftTableAndChains(nftPath, out error))
            return false;

        string proto = isIpv6 ? "ip6" : "ip";
        var outRes = RunTool(nftPath, "add", "rule", "inet", NftTable, "output", proto, "daddr", ip, "drop", "comment", $"\"{ruleName}\"");
        if (!outRes.Success)
        {
            error = outRes.Output;
            return false;
        }

        var inRes = RunTool(nftPath, "add", "rule", "inet", NftTable, "input", proto, "saddr", ip, "drop", "comment", $"\"{ruleName}_In\"");
        if (!inRes.Success)
        {
            RemoveRulesFromNft(nftPath, ruleName, out _);
            error = $"Inbound nft rule failed (outbound rolled back): {inRes.Output}";
            return false;
        }

        return true;
    }

    private static bool RemoveRulesFromNft(string nftPath, string ruleName, out string error)
    {
        error = string.Empty;
        var listRes = RunTool(nftPath, "-a", "list", "table", "inet", NftTable);
        if (!listRes.Success)
        {
            error = listRes.Output;
            return false;
        }

        bool removed = false;
        string currentChain = string.Empty;

        foreach (string rawLine in listRes.Output.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.StartsWith("chain ", StringComparison.Ordinal))
            {
                string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2) currentChain = parts[1];
                continue;
            }

            if (string.IsNullOrEmpty(currentChain)) continue;

            if (line.Contains($"comment \"{ruleName}\"", StringComparison.Ordinal) ||
                line.Contains($"comment \"{ruleName}_In\"", StringComparison.Ordinal))
            {
                var handleMatch = NftHandleRegex().Match(line);
                if (handleMatch.Success)
                {
                    var delRes = RunTool(nftPath, "delete", "rule", "inet", NftTable, currentChain, "handle", handleMatch.Groups[1].Value);
                    if (delRes.Success) removed = true;
                }
            }
        }

        return removed;
    }

    private static bool BlockIpWithIptables(string iptPath, string ip, string ruleName, out string error)
    {
        error = string.Empty;

        var outRes = RunTool(iptPath, "-I", "OUTPUT", "1", "-d", ip, "-m", "comment", "--comment", ruleName, "-j", "DROP");
        if (!outRes.Success)
        {
            error = outRes.Output;
            return false;
        }

        var inRes = RunTool(iptPath, "-I", "INPUT", "1", "-s", ip, "-m", "comment", "--comment", $"{ruleName}_In", "-j", "DROP");
        if (!inRes.Success)
        {
            RunTool(iptPath, "-D", "OUTPUT", "-d", ip, "-m", "comment", "--comment", ruleName, "-j", "DROP");
            error = $"Inbound iptables rule failed (outbound rolled back): {inRes.Output}";
            return false;
        }

        return true;
    }

    private static bool RemoveRulesFromIptables(string iptPath, string ruleName)
    {
        bool removed = false;
        foreach (string chain in new[] { "OUTPUT", "INPUT" })
        {
            var listRes = RunTool(iptPath, "-L", chain, "--line-numbers", "-n");
            if (!listRes.Success) continue;

            var lineNums = new List<int>();
            foreach (string rawLine in listRes.Output.Split('\n'))
            {
                if (rawLine.Contains($"/* {ruleName} */", StringComparison.Ordinal) ||
                    rawLine.Contains($"/* {ruleName}_In */", StringComparison.Ordinal))
                {
                    string[] parts = rawLine.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length > 0 && int.TryParse(parts[0], out int num))
                    {
                        lineNums.Add(num);
                    }
                }
            }

            // Delete from highest line number downwards so indices don't shift
            foreach (int num in lineNums.OrderByDescending(n => n))
            {
                if (RunTool(iptPath, "-D", chain, num.ToString()).Success)
                {
                    removed = true;
                }
            }
        }
        return removed;
    }

    private static (bool Success, string Output) RunTool(string fileName, params string[] args)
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
            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }

            using var proc = Process.Start(psi);
            if (proc == null) return (false, $"Failed to start {fileName}.");

            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (false, $"{Path.GetFileName(fileName)} timed out after 5000ms.");
            }

            string stdout = stdoutTask.GetAwaiter().GetResult();
            string stderr = stderrTask.GetAwaiter().GetResult();
            string output = string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout} | {stderr}";
            return (proc.ExitCode == 0, output.Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    [GeneratedRegex(@"#\s*handle\s+(\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex NftHandleRegex();
}
