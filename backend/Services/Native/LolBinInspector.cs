using System.Text;
using System.Text.RegularExpressions;

namespace SysGuard.Backend.Services.Native;

/// <summary>
/// Inspects process command-line arguments to detect Living-off-the-Land Binary (LOLBin)
/// abuse, obfuscated/Base64 PowerShell, proxy execution, and remote payload staging.
/// </summary>
public static partial class LolBinInspector
{
    public record LolBinFinding(
        string RuleId,
        string ProcessName,
        string Technique,
        string Severity,
        string Confidence,
        string Summary,
        string CommandLine,
        string? DecodedPayload,
        bool ShouldTerminate
    );

    public static LolBinFinding? Inspect(
        string processName,
        string executablePath,
        string commandLine,
        string parentName = "")
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;

        // Bounded input length to prevent regex ReDoS / memory exhaustion
        if (commandLine.Length > 16384)
        {
            commandLine = commandLine[..16384];
        }

        string proc = Path.GetFileNameWithoutExtension(
            string.IsNullOrWhiteSpace(processName) ? executablePath : processName).ToLowerInvariant();
        string lowerCmd = commandLine.ToLowerInvariant();

        // Exclude SysGuard's own benign diagnostic subprocesses
        if (proc == "schtasks" && lowerCmd.Contains("/query /fo csv /v"))
        {
            return null;
        }

        // 1. PowerShell / pwsh obfuscation & remote cradle detection
        if (proc is "powershell" or "pwsh" or "powershell_ise")
        {
            return InspectPowerShell(processName, commandLine, lowerCmd);
        }

        // 2. mshta.exe (HTA / VBScript / JavaScript remote or temp execution)
        if (proc == "mshta")
        {
            if (HasRemoteUrl(lowerCmd) ||
                lowerCmd.Contains("javascript:") ||
                lowerCmd.Contains("vbscript:") ||
                lowerCmd.Contains("createobject") ||
                lowerCmd.Contains("wscript.shell") ||
                IsUserWritableStagingPath(lowerCmd))
            {
                return new LolBinFinding(
                    "LOLBIN_MSHTA_EXEC",
                    processName,
                    "T1218.005 — Signed Binary Proxy Execution: Mshta",
                    "Critical",
                    "High",
                    "mshta.exe invoked with script/URL or user-writable staging payload.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 3. certutil.exe (file download / Base64 or hex decoding abuse)
        if (proc == "certutil")
        {
            bool isDownload = (lowerCmd.Contains("-urlcache") || lowerCmd.Contains("/urlcache") ||
                               lowerCmd.Contains("-verifyctl") || lowerCmd.Contains("/verifyctl")) &&
                              (HasRemoteUrl(lowerCmd) || lowerCmd.Contains("-split") || lowerCmd.Contains(" -f "));
            bool isDecode = lowerCmd.Contains("-decode") || lowerCmd.Contains("/decode") ||
                            lowerCmd.Contains("-decodehex") || lowerCmd.Contains("/decodehex");

            if (isDownload || isDecode)
            {
                return new LolBinFinding(
                    isDownload ? "LOLBIN_CERTUTIL_DOWNLOAD" : "LOLBIN_CERTUTIL_DECODE",
                    processName,
                    "T1105 / T1140 — Certutil Payload Download or Decoding",
                    "Critical",
                    "High",
                    isDownload
                        ? "certutil.exe attempted remote file retrieval via URL cache flags."
                        : "certutil.exe invoked to decode obfuscated/Base64 payload on disk.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 4. rundll32.exe (scriptlet proxy or untrusted/temp DLL load)
        if (proc == "rundll32")
        {
            if (lowerCmd.Contains("javascript:") ||
                lowerCmd.Contains("vbscript:") ||
                lowerCmd.Contains("runhtmlapplication") ||
                lowerCmd.Contains("launchapplication") ||
                lowerCmd.Contains("routethecall") ||
                (lowerCmd.Contains("url.dll") && HasRemoteUrl(lowerCmd)) ||
                IsUserWritableStagingPath(lowerCmd))
            {
                return new LolBinFinding(
                    "LOLBIN_RUNDLL32_ABUSE",
                    processName,
                    "T1218.011 — Signed Binary Proxy Execution: Rundll32",
                    "Critical",
                    "High",
                    "rundll32.exe executed suspicious scriptlet, URL protocol, or DLL from a writable/temp folder.",
                    commandLine,
                    null,
                    true);
            }

            // Check whether rundll32 points to an existing DLL that is unsigned or tampered
            string? dllTarget = ExtractDllArgument(commandLine);
            if (!string.IsNullOrWhiteSpace(dllTarget) && File.Exists(dllTarget))
            {
                var sig = Win32SignatureApi.VerifyFile(dllTarget);
                if (sig.Status is "Unsigned" or "Tampered" or "Untrusted_Root")
                {
                    return new LolBinFinding(
                        "LOLBIN_RUNDLL32_UNSIGNED_DLL",
                        processName,
                        "T1218.011 — Rundll32 Loading Unsigned/Untrusted DLL",
                        "Critical",
                        "Medium",
                        $"rundll32.exe attempted to load {sig.Status} DLL: {dllTarget}",
                        commandLine,
                        null,
                        true);
                }
            }
        }

        // 5. bitsadmin.exe (BITS download / persistence job abuse)
        if (proc == "bitsadmin")
        {
            if (lowerCmd.Contains("/transfer") ||
                lowerCmd.Contains("/addfile") ||
                lowerCmd.Contains("/setnotifycmdline") ||
                (lowerCmd.Contains("/create") && HasRemoteUrl(lowerCmd)))
            {
                return new LolBinFinding(
                    "LOLBIN_BITSADMIN_TRANSFER",
                    processName,
                    "T1197 — BITS Jobs Payload Staging / Execution",
                    "Critical",
                    "High",
                    "bitsadmin.exe invoked with background download transfer or notification command execution flags.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 6. regsvr32.exe Squiblydoo / COM scriptlet proxy
        if (proc == "regsvr32")
        {
            if ((lowerCmd.Contains("/i:") || lowerCmd.Contains("-i:")) &&
                (HasRemoteUrl(lowerCmd) || lowerCmd.Contains("scrobj.dll") || lowerCmd.Contains(".sct")))
            {
                return new LolBinFinding(
                    "LOLBIN_REGSVR32_SQUID",
                    processName,
                    "T1218.010 — Regsvr32 Scriptlet Proxy Execution",
                    "Critical",
                    "High",
                    "regsvr32.exe attempted COM scriptlet/remote URL proxy execution.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 7. wscript / cscript running scripts from Temp / Downloads or remote URLs
        if (proc is "wscript" or "cscript")
        {
            if (HasRemoteUrl(lowerCmd) || IsUserWritableStagingPath(lowerCmd))
            {
                return new LolBinFinding(
                    "LOLBIN_SCRIPT_HOST",
                    processName,
                    "T1059.005 / T1059.007 — Windows Script Host Staging",
                    "Critical",
                    "Medium",
                    $"{processName} launched script from Temp/Downloads or referencing remote URL.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 8. Linux POSIX shells (sh/bash/dash/zsh/ksh): reverse shells, curl|sh cradles, /dev/tcp sockets, or base64|sh
        if (proc is "sh" or "bash" or "dash" or "zsh" or "ksh")
        {
            bool hasDevTcp = lowerCmd.Contains("/dev/tcp/") || lowerCmd.Contains("/dev/udp/");
            bool hasPipeToShell = (lowerCmd.Contains("curl ") || lowerCmd.Contains("wget ")) &&
                                  HasRemoteUrl(lowerCmd) &&
                                  (lowerCmd.Contains("| sh") || lowerCmd.Contains("|sh") ||
                                   lowerCmd.Contains("| bash") || lowerCmd.Contains("|bash"));
            bool hasBase64Shell = lowerCmd.Contains("base64") &&
                                  (lowerCmd.Contains(" -d") || lowerCmd.Contains("--decode")) &&
                                  (lowerCmd.Contains("| sh") || lowerCmd.Contains("|sh") ||
                                   lowerCmd.Contains("| bash") || lowerCmd.Contains("|bash"));
            bool hasInteractiveRedirect = lowerCmd.Contains(" -i") &&
                                          (lowerCmd.Contains(">&") || lowerCmd.Contains("0>&1") || lowerCmd.Contains("mkfifo"));

            if (hasDevTcp || hasPipeToShell || hasBase64Shell || hasInteractiveRedirect)
            {
                return new LolBinFinding(
                    hasDevTcp || hasInteractiveRedirect ? "LOLBIN_LINUX_REVERSE_SHELL" : "LOLBIN_LINUX_SHELL_CRADLE",
                    processName,
                    "T1059.004 — Unix Shell Reverse Shell / Remote Execution Cradle",
                    "Critical",
                    "High",
                    hasDevTcp || hasInteractiveRedirect
                        ? $"{processName} invoked with interactive reverse-shell redirection (/dev/tcp or FIFO)."
                        : $"{processName} invoked with piped remote download or Base64 decode-to-shell cradle.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 9. Linux netcat / ncat / socat interactive shell execution
        if (proc is "nc" or "ncat" or "netcat" or "socat")
        {
            bool ncExec = (lowerCmd.Contains(" -e ") || lowerCmd.Contains(" -c ") || lowerCmd.Contains("--sh-exec")) &&
                          (lowerCmd.Contains("/bin/sh") || lowerCmd.Contains("/bin/bash") || lowerCmd.Contains("sh"));
            bool socatExec = proc == "socat" && lowerCmd.Contains("exec:") &&
                             (lowerCmd.Contains("tcp:") || lowerCmd.Contains("tcp4:") || lowerCmd.Contains("tcp6:"));

            if (ncExec || socatExec)
            {
                return new LolBinFinding(
                    "LOLBIN_LINUX_NETCAT_SHELL",
                    processName,
                    "T1059.004 / T1095 — Netcat / Socat Reverse Shell",
                    "Critical",
                    "High",
                    $"{processName} invoked to bind or connect an interactive system shell over the network.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 10. Linux scripting interpreters (python/perl/ruby/php) executing inline socket/pty reverse shells
        if (proc is "python" or "python3" or "perl" or "ruby" or "php")
        {
            bool hasSocket = lowerCmd.Contains("socket") || lowerCmd.Contains("fsockopen") || lowerCmd.Contains("tcpsocket");
            bool hasShellSpawn = lowerCmd.Contains("/bin/sh") || lowerCmd.Contains("/bin/bash") ||
                                 lowerCmd.Contains("pty.spawn") || lowerCmd.Contains("os.dup2") ||
                                 lowerCmd.Contains("subprocess.call");

            if (hasSocket && hasShellSpawn)
            {
                return new LolBinFinding(
                    "LOLBIN_SCRIPT_REVERSE_SHELL",
                    processName,
                    "T1059.006 — Script Interpreter Reverse Shell",
                    "Critical",
                    "High",
                    $"{processName} executed an inline socket-backed shell/PTY reverse connection.",
                    commandLine,
                    null,
                    true);
            }
        }

        // 11. curl / wget staging executable payloads directly into volatile Linux /tmp or /dev/shm directories
        if (proc is "curl" or "wget")
        {
            bool writesToVolatile = (lowerCmd.Contains(" -o ") || lowerCmd.Contains(" -o/") || lowerCmd.Contains(" --output")) &&
                                    (lowerCmd.Contains("/tmp/") || lowerCmd.Contains("/dev/shm/") || lowerCmd.Contains("/var/tmp/"));
            if (HasRemoteUrl(lowerCmd) && writesToVolatile &&
                (lowerCmd.Contains("chmod +x") || lowerCmd.Contains(".sh") || lowerCmd.Contains(".elf")))
            {
                return new LolBinFinding(
                    "LOLBIN_LINUX_REMOTE_STAGER",
                    processName,
                    "T1105 — Ingress Tool Transfer to Volatile Directory",
                    "Critical",
                    "Medium",
                    $"{processName} staged remote executable/script payload directly into a volatile Linux temp directory.",
                    commandLine,
                    null,
                    true);
            }
        }

        return null;
    }

    private static LolBinFinding? InspectPowerShell(string processName, string commandLine, string lowerCmd)
    {
        var encMatch = EncodedFlagRegex().Match(commandLine);
        bool hasEncodedFlag = encMatch.Success;
        bool hasBase64Decode = lowerCmd.Contains("frombase64string");
        bool hasHiddenWindow = (lowerCmd.Contains("-w hidden") || lowerCmd.Contains("-windowstyle hidden") ||
                                lowerCmd.Contains("-win hidden")) &&
                               (lowerCmd.Contains("-nop") || lowerCmd.Contains("-noprofile"));
        bool hasDownloadCradle = lowerCmd.Contains("downloadstring") ||
                                 lowerCmd.Contains("downloadfile") ||
                                 lowerCmd.Contains("net.webclient") ||
                                 lowerCmd.Contains("invoke-expression") ||
                                 Regex.IsMatch(lowerCmd, @"(^|[\s;|&])iex([\s(]|$)") ||
                                 ((lowerCmd.Contains("invoke-webrequest") || lowerCmd.Contains("invoke-restmethod") ||
                                   Regex.IsMatch(lowerCmd, @"\b(iwr|irm)\b")) && HasRemoteUrl(lowerCmd));

        if (!hasEncodedFlag && !hasBase64Decode && !hasDownloadCradle && !(hasHiddenWindow && HasRemoteUrl(lowerCmd)))
        {
            return null;
        }

        string? decodedPreview = null;
        if (hasEncodedFlag && encMatch.Groups.Count > 1)
        {
            decodedPreview = TryDecodePowerShellBase64(encMatch.Groups[1].Value);
        }

        string reason = hasEncodedFlag
            ? "Obfuscated PowerShell (-EncodedCommand / Base64) detected at launch."
            : hasDownloadCradle
                ? "PowerShell memory download/execution cradle (IEX / WebClient) detected."
                : "PowerShell FromBase64String obfuscation detected.";

        if (!string.IsNullOrWhiteSpace(decodedPreview))
        {
            string shortDecoded = decodedPreview.Length > 220 ? decodedPreview[..220] + "..." : decodedPreview;
            reason += $" Decoded: {shortDecoded}";
        }

        return new LolBinFinding(
            hasEncodedFlag ? "LOLBIN_PS_ENCODED" : "LOLBIN_PS_CRADLE",
            processName,
            "T1059.001 — Obfuscated / Encoded PowerShell Execution",
            "Critical",
            hasEncodedFlag || hasDownloadCradle ? "High" : "Medium",
            reason,
            commandLine,
            decodedPreview,
            true);
    }

    private static string? TryDecodePowerShellBase64(string token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        string clean = token.Trim('"', '\'');
        // Pad Base64 if needed
        int mod = clean.Length % 4;
        if (mod != 0) clean = clean.PadRight(clean.Length + (4 - mod), '=');

        try
        {
            byte[] raw = Convert.FromBase64String(clean);
            string unicode = Encoding.Unicode.GetString(raw).Replace("\0", string.Empty).Trim();
            if (!string.IsNullOrWhiteSpace(unicode) && unicode.Any(char.IsLetterOrDigit))
            {
                return unicode;
            }
            string utf8 = Encoding.UTF8.GetString(raw).Trim();
            return string.IsNullOrWhiteSpace(utf8) ? null : utf8;
        }
        catch
        {
            return null;
        }
    }

    private static string? ExtractDllArgument(string commandLine)
    {
        var m = DllPathRegex().Match(commandLine);
        if (!m.Success) return null;
        string candidate = Environment.ExpandEnvironmentVariables(m.Value.Trim('"', '\'', ' '));
        if (File.Exists(candidate)) return candidate;
        string sysCandidate = Path.Combine(Environment.SystemDirectory, Path.GetFileName(candidate));
        return File.Exists(sysCandidate) ? sysCandidate : candidate;
    }

    private static bool HasRemoteUrl(string lowerCmd) =>
        lowerCmd.Contains("http://") || lowerCmd.Contains("https://") || lowerCmd.Contains("ftp://");

    private static bool IsUserWritableStagingPath(string lowerCmd) =>
        lowerCmd.Contains(@"\appdata\local\temp\") ||
        lowerCmd.Contains(@"\appdata\roaming\") ||
        lowerCmd.Contains(@"%temp%") ||
        lowerCmd.Contains(@"%tmp%") ||
        lowerCmd.Contains(@"\users\public\") ||
        lowerCmd.Contains(@"\downloads\") ||
        lowerCmd.Contains("/tmp/") ||
        lowerCmd.Contains("/var/tmp/") ||
        lowerCmd.Contains("/dev/shm/");

    [GeneratedRegex(@"(?:^|\s)(?:-|/)(?:e|ec|en|enc|enco|encoded|encodedcommand)\s+([""']?[A-Za-z0-9+/=]{8,}[""']?)", RegexOptions.IgnoreCase)]
    private static partial Regex EncodedFlagRegex();

    [GeneratedRegex(@"(?:""[^""]+\.(?:dll|ocx|cpl)""|[A-Za-z]:\\[^\s,""]+\.(?:dll|ocx|cpl))", RegexOptions.IgnoreCase)]
    private static partial Regex DllPathRegex();
}
