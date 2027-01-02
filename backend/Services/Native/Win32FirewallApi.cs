using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static partial class Win32FirewallApi
{
    private static readonly char[] ForbiddenChars = ['"', '\'', ';', '&', '|', '<', '>', '`', '$', '\r', '\n', '\0'];

    [GeneratedRegex(@"^SysGuard_Block_[A-Za-z0-9_.\-]{1,120}$", RegexOptions.CultureInvariant)]
    private static partial Regex AllowedRuleNameRegex();

    [GeneratedRegex(@"[^A-Za-z0-9_\-]", RegexOptions.CultureInvariant)]
    private static partial Regex UnsafeRuleSegmentRegex();

    public static bool TryValidateIpAddress(string? ipAddress, out IPAddress? parsedIp, out string error)
    {
        parsedIp = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(ipAddress))
        {
            error = "IP address is required.";
            return false;
        }

        string trimmed = ipAddress.Trim();
        if (trimmed.IndexOfAny(ForbiddenChars) >= 0 || trimmed.Any(char.IsWhiteSpace) || trimmed.Any(char.IsControl))
        {
            error = "IP address contains invalid or disallowed characters.";
            return false;
        }

        if (!IPAddress.TryParse(trimmed, out var ip))
        {
            error = $"Invalid IP address syntax: '{trimmed}'.";
            return false;
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            error = $"Refused to block loopback or unspecified address '{ip}'.";
            return false;
        }

        parsedIp = ip;
        return true;
    }

    public static bool TryValidateExecutablePath(
        string? executablePath,
        out string canonicalPath,
        out string error,
        bool requireFileExists = true)
    {
        canonicalPath = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(executablePath))
        {
            error = "Executable path is required.";
            return false;
        }

        string trimmed = executablePath.Trim();
        if (trimmed.IndexOfAny(ForbiddenChars) >= 0 ||
            trimmed.Contains('*') ||
            trimmed.Contains('?') ||
            trimmed.Any(char.IsControl))
        {
            error = "Executable path contains disallowed characters.";
            return false;
        }

        if (!Path.IsPathRooted(trimmed))
        {
            error = "Executable path must be an absolute rooted path.";
            return false;
        }

        // Reject explicit parent-directory traversal segments before canonicalization
        string[] segments = trimmed.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        if (segments.Any(s => s == ".."))
        {
            error = "Executable path must not contain directory traversal segments ('..').";
            return false;
        }

        try
        {
            canonicalPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex)
        {
            error = $"Invalid executable path: {ex.Message}";
            return false;
        }

        if (OperatingSystem.IsWindows() && !canonicalPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            error = "Firewall program rules only permit .exe executable targets.";
            return false;
        }

        if (requireFileExists && !File.Exists(canonicalPath))
        {
            error = $"Executable file does not exist: '{canonicalPath}'.";
            return false;
        }

        return true;
    }

    public static bool TryValidateRuleName(string? ruleName, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(ruleName))
        {
            error = "Firewall rule name is required.";
            return false;
        }

        if (!AllowedRuleNameRegex().IsMatch(ruleName))
        {
            error = "Firewall rule name must match SysGuard's managed rule naming policy.";
            return false;
        }

        return true;
    }

    public static bool BlockRemoteIp(string ipAddress, out string ruleName, out string error)
    {
        ruleName = string.Empty;
        error = string.Empty;

        if (!TryValidateIpAddress(ipAddress, out var parsedIp, out error) || parsedIp == null)
        {
            return false;
        }

        string canonicalIp = parsedIp.ToString();
        ruleName = $"SysGuard_Block_IP_{canonicalIp.Replace(".", "_").Replace(":", "_")}";

        if (!TryValidateRuleName(ruleName, out error))
        {
            ruleName = string.Empty;
            return false;
        }

        if (OperatingSystem.IsLinux())
        {
            if (LinuxFirewallApi.BlockRemoteIp(parsedIp, ruleName, out error))
            {
                return true;
            }
            ruleName = string.Empty;
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            error = "Host firewall management is supported on Windows and Linux.";
            ruleName = string.Empty;
            return false;
        }

        try
        {
            var outResult = RunNetsh(
                "advfirewall", "firewall", "add", "rule",
                $"name={ruleName}",
                "dir=out",
                "action=block",
                $"remoteip={canonicalIp}",
                "enable=yes");

            if (!outResult.Success)
            {
                error = outResult.Output;
                return false;
            }

            var inResult = RunNetsh(
                "advfirewall", "firewall", "add", "rule",
                $"name={ruleName}_In",
                "dir=in",
                "action=block",
                $"remoteip={canonicalIp}",
                "enable=yes");

            if (!inResult.Success)
            {
                // Roll back outbound rule so partial half-blocked state is not silently committed
                RunNetsh("advfirewall", "firewall", "delete", "rule", $"name={ruleName}");
                error = $"Inbound rule failed (outbound rolled back): {inResult.Output}";
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool BlockExecutable(string executablePath, out string ruleName, out string error)
    {
        ruleName = string.Empty;
        error = string.Empty;

        if (!TryValidateExecutablePath(executablePath, out string canonicalPath, out error, requireFileExists: true))
        {
            return false;
        }

        if (OperatingSystem.IsLinux())
        {
            return LinuxFirewallApi.BlockExecutable(canonicalPath, out ruleName, out error);
        }

        if (!OperatingSystem.IsWindows())
        {
            error = "Host firewall management is supported on Windows and Linux.";
            return false;
        }

        string rawFileName = Path.GetFileNameWithoutExtension(canonicalPath);
        string safeFileName = UnsafeRuleSegmentRegex().Replace(rawFileName, "_");
        if (string.IsNullOrWhiteSpace(safeFileName)) safeFileName = "app";
        if (safeFileName.Length > 48) safeFileName = safeFileName[..48];

        string pathHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalPath.ToLowerInvariant())))[..12].ToLowerInvariant();
        ruleName = $"SysGuard_Block_App_{safeFileName}_{pathHash}";

        if (!TryValidateRuleName(ruleName, out error))
        {
            ruleName = string.Empty;
            return false;
        }

        try
        {
            var outResult = RunNetsh(
                "advfirewall", "firewall", "add", "rule",
                $"name={ruleName}",
                "dir=out",
                "action=block",
                $"program={canonicalPath}",
                "enable=yes");

            if (!outResult.Success)
            {
                error = outResult.Output;
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool RemoveRule(string ruleName, out string error)
    {
        error = string.Empty;

        if (!TryValidateRuleName(ruleName, out error))
        {
            return false;
        }

        if (OperatingSystem.IsLinux())
        {
            return LinuxFirewallApi.RemoveRule(ruleName, out error);
        }

        if (!OperatingSystem.IsWindows())
        {
            error = "Host firewall management is supported on Windows and Linux.";
            return false;
        }

        try
        {
            var result = RunNetsh("advfirewall", "firewall", "delete", "rule", $"name={ruleName}");

            // Also attempt to delete potential Inbound pair
            RunNetsh("advfirewall", "firewall", "delete", "rule", $"name={ruleName}_In");

            if (!result.Success)
            {
                error = result.Output;
            }
            return result.Success;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static (bool Success, string Output) RunNetsh(params string[] args)
    {
        try
        {
            string netshPath = Path.Combine(Environment.SystemDirectory, "netsh.exe");
            var psi = new ProcessStartInfo
            {
                FileName = netshPath,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }

            using var process = Process.Start(psi);
            if (process == null) return (false, "Failed to start netsh.exe process.");

            // Read stdout and stderr concurrently to avoid pipe buffer deadlocks
            Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = process.StandardError.ReadToEndAsync();

            if (!process.WaitForExit(5000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return (false, "netsh.exe execution timed out after 5000ms.");
            }

            string stdout = stdoutTask.GetAwaiter().GetResult();
            string stderr = stderrTask.GetAwaiter().GetResult();

            bool success = process.ExitCode == 0;
            string output = string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout} | {stderr}";
            return (success, output.Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}
