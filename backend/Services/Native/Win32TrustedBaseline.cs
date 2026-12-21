namespace SysGuard.Backend.Services.Native;

/// <summary>
/// Unified Source of Truth for Process Trust, System Baselines, and Browser Signatures.
/// Consolidates previously fragmented static whitelists across SpywareDetector, Win32HookApi,
/// and StealerProtectionService.
/// </summary>
public static class Win32TrustedBaseline
{
    private static readonly HashSet<string> SystemAndVendorProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "dwm", "ctfmon", "textinputhost", "searchhost", "taskmgr", "system",
        "antigravity", "agy", "code", "devenv", "brave", "chrome", "msedge", "firefox",
        "discord", "steam", "logioptionsplus", "razer", "corsair", "nvidia", "amd", "sysguard",
        "whatsapp", "telegram", "spotify", "slack", "zoom", "obsidian", "powertoys",
        "powertoys.keyboardmanagerengine", "powertoys.runner", "autohotkey", "sharex",
        "lightshot", "everything", "notion", "rider", "idea", "pycharm", "webstorm", "datagrip",
        "node", "git", "dotnet", "python", "SearchIndexer"
    };

    private static readonly HashSet<string> KernelPseudoProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "registry", "memory compression"
    };

    private static readonly HashSet<string> InviolableCriticalSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "smss", "csrss", "wininit", "services", "lsass", "lsm", "svchost", "fontdrvhost",
        "dwm", "explorer", "spoolsv", "audiodg", "conhost", "sihost", "taskhostw",
        "runtimebroker", "securityhealthservice", "msmpeng", "mpdefendercoreservice",
        "nissrv", "werfault", "winlogon"
    };

    private static readonly HashSet<string> DefenderCriticalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "msmpeng", "mpdefendercoreservice", "nissrv"
    };

    private static string NormalizeProcessBaseName(string processName)
    {
        string fileName = Path.GetFileName(processName.Trim());
        if (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return fileName[..^4];
        }
        return fileName;
    }

    private static bool IsAuthenticWindowsSystemPath(string cleanName, string exePath)
    {
        string normalized;
        try
        {
            normalized = Path.GetFullPath(exePath.Trim());
        }
        catch
        {
            return false;
        }

        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + @"\";
        string sys32 = Path.Combine(winDir, "System32") + @"\";
        string sysWow64 = Path.Combine(winDir, "SysWOW64") + @"\";
        string winSxs = Path.Combine(winDir, "WinSxS") + @"\";

        if (normalized.StartsWith(sys32, StringComparison.OrdinalIgnoreCase) ||
            normalized.StartsWith(sysWow64, StringComparison.OrdinalIgnoreCase) ||
            normalized.StartsWith(winSxs, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (cleanName.Equals("explorer", StringComparison.OrdinalIgnoreCase) &&
            normalized.Equals(Path.Combine(winDir, "explorer.exe"), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (DefenderCriticalProcesses.Contains(cleanName))
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\') + @"\";
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\') + @"\";
            if (normalized.StartsWith(Path.Combine(programData, "Microsoft", "Windows Defender", "Platform") + @"\", StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith(Path.Combine(programFiles, "Windows Defender") + @"\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether a process is an inviolable Windows OS component.
    /// When an executable path is known, validates that the binary actually resides in an
    /// authentic Windows system directory so malware masquerading as svchost.exe or lsass.exe
    /// outside System32 remains remediable. When no path is available (e.g., PPL/access denied),
    /// fails safe to protected.
    /// </summary>
    public static bool IsCriticalWindowsProcess(string processName, string? exePath = null)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;

        string clean = NormalizeProcessBaseName(processName);
        if (KernelPseudoProcesses.Contains(clean))
        {
            return true;
        }

        if (InviolableCriticalSystemProcesses.Contains(clean))
        {
            if (string.IsNullOrWhiteSpace(exePath))
            {
                // Fail-safe when path cannot be inspected (e.g., PPL or restricted handle)
                return true;
            }

            return IsAuthenticWindowsSystemPath(clean, exePath);
        }

        return false;
    }

    private static readonly HashSet<string> LegitimateBrowserProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "brave", "firefox", "devenv", "SysGuard.Backend",
        "explorer", "SearchIndexer", "taskmgr", "system"
    };

    private static readonly HashSet<string> KnownRemoteAdminTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "anydesk", "teamviewer", "rustdesk", "screenconnect", "vncviewer", "winvnc", "tv_w32",
        "remotepc", "splashtop", "ammyy", "radmin", "netwire", "remcos", "asyncrat",
        "quasarrat", "njrat", "darkcomet", "warzone", "nanocore", "agenttesla", "redline",
        "vidar", "lumma", "tightvnc", "ultravnc", "nomachine"
    };

    public static bool IsSystemOrVendorProcess(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        string clean = NormalizeProcessBaseName(processName);
        return SystemAndVendorProcesses.Contains(clean);
    }

    public static bool IsLegitimateBrowserProcess(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        string clean = NormalizeProcessBaseName(processName);
        return LegitimateBrowserProcesses.Contains(clean);
    }

    public static bool IsKnownRemoteTool(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        string clean = NormalizeProcessBaseName(processName);
        return KnownRemoteAdminTools.Contains(clean);
    }
}
