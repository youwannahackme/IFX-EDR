using System.Runtime.InteropServices;

namespace SysGuard.Backend.Services.Native;

/// <summary>
/// Cross-platform host path and identity resolver.
/// Preserves C:\ProgramData\SysGuard on Windows while using writable, standards-compliant
/// Linux directories (/var/lib/sysguard for root, $XDG_DATA_HOME/sysguard for standard users).
/// </summary>
public static class PlatformPaths
{
    public static string GetAppDataDirectory()
    {
        string? custom = Environment.GetEnvironmentVariable("SYSGUARD_DATA_DIR");
        if (!string.IsNullOrWhiteSpace(custom))
        {
            return Path.GetFullPath(custom.Trim());
        }

        if (OperatingSystem.IsWindows())
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(programData, "SysGuard");
        }

        // On Linux, Environment.SpecialFolder.CommonApplicationData maps to /usr/share (often read-only).
        if (OperatingSystem.IsLinux())
        {
            if (Linux.LinuxSecurityApi.GetEffectiveUid() == 0)
            {
                return "/var/lib/sysguard";
            }

            string? xdgData = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
            if (!string.IsNullOrWhiteSpace(xdgData))
            {
                return Path.Combine(xdgData.Trim(), "sysguard");
            }

            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(home))
            {
                return Path.Combine(home, ".local", "share", "sysguard");
            }

            return Path.Combine(Path.GetTempPath(), $"sysguard-{Linux.LinuxSecurityApi.GetEffectiveUid()}");
        }

        // macOS / other Unix fallback
        string fallbackHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return !string.IsNullOrWhiteSpace(fallbackHome)
            ? Path.Combine(fallbackHome, ".sysguard")
            : Path.Combine(Path.GetTempPath(), "sysguard");
    }

    public static string GetSecurityDirectory() => Path.Combine(GetAppDataDirectory(), "Security");

    public static string GetVaultDirectory() => Path.Combine(GetAppDataDirectory(), "Vault");

    public static string GetDatabasePath() => Path.Combine(GetAppDataDirectory(), "sysguard.db");

    public static string GetHoneypotBaseDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localAppData, "SysGuard", "Honeypots");
        }

        return Path.Combine(GetAppDataDirectory(), "Honeypots");
    }

    public static List<string> GetCanaryTargetDirectories()
    {
        var dirs = new List<string>();
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (OperatingSystem.IsWindows())
        {
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Desktop));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyPictures));
            if (!string.IsNullOrWhiteSpace(home))
                dirs.Add(Path.Combine(home, "Downloads"));
        }
        else if (!string.IsNullOrWhiteSpace(home))
        {
            dirs.Add(Path.Combine(home, "Documents"));
            dirs.Add(Path.Combine(home, "Desktop"));
            dirs.Add(Path.Combine(home, "Pictures"));
            dirs.Add(Path.Combine(home, "Downloads"));
        }

        return dirs.Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d))
                   .Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)
                   .ToList();
    }

    public static List<(string BrowserName, string DirectoryPath)> GetBrowserCredentialDirectories()
    {
        var results = new List<(string, string)>();

        if (OperatingSystem.IsWindows())
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            results.Add(("Google Chrome", Path.Combine(localAppData, "Google", "Chrome", "User Data")));
            results.Add(("Google Chrome", Path.Combine(localAppData, "Google", "Chrome", "User Data", "Default")));
            results.Add(("Microsoft Edge", Path.Combine(localAppData, "Microsoft", "Edge", "User Data")));
            results.Add(("Microsoft Edge", Path.Combine(localAppData, "Microsoft", "Edge", "User Data", "Default")));
            results.Add(("Brave Browser", Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data")));
            results.Add(("Brave Browser", Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data", "Default")));
            results.Add(("Mozilla Firefox", Path.Combine(appData, "Mozilla", "Firefox", "Profiles")));
            return results;
        }

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(home)) return results;

        string xdgConfig = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } cfg
            ? cfg.Trim()
            : Path.Combine(home, ".config");

        results.Add(("Google Chrome", Path.Combine(xdgConfig, "google-chrome")));
        results.Add(("Google Chrome", Path.Combine(xdgConfig, "google-chrome", "Default")));
        results.Add(("Chromium", Path.Combine(xdgConfig, "chromium")));
        results.Add(("Chromium", Path.Combine(xdgConfig, "chromium", "Default")));
        results.Add(("Microsoft Edge", Path.Combine(xdgConfig, "microsoft-edge")));
        results.Add(("Microsoft Edge", Path.Combine(xdgConfig, "microsoft-edge", "Default")));
        results.Add(("Brave Browser", Path.Combine(xdgConfig, "BraveSoftware", "Brave-Browser")));
        results.Add(("Brave Browser", Path.Combine(xdgConfig, "BraveSoftware", "Brave-Browser", "Default")));
        results.Add(("Mozilla Firefox", Path.Combine(home, ".mozilla", "firefox")));
        results.Add(("SSH Keys", Path.Combine(home, ".ssh")));
        results.Add(("AWS Credentials", Path.Combine(home, ".aws")));
        results.Add(("GnuPG Keyring", Path.Combine(home, ".gnupg")));
        return results;
    }

    public static bool IsSystemOrKernelPid(int pid)
    {
        if (OperatingSystem.IsWindows()) return pid <= 4;
        return pid <= 1; // PID 1 is systemd/init on Linux; regular user PIDs start at 2+
    }
}
