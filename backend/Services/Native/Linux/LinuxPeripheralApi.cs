using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux peripheral security primitives:
/// - Active webcam (/dev/video*) and microphone (PipeWire/PulseAudio source-outputs + ALSA /dev/snd/pcm*c) detection
/// - USB HID keyboard enumeration via /proc/bus/input/devices &amp; /sys/class/input (formatted with VID_xxxx&amp;PID_xxxx)
/// - Wayland (wl-paste/wl-copy) and X11 (xclip/xsel) clipboard reading &amp; wiping
/// - Workstation screen lock via loginctl / xdg-screensaver
/// </summary>
public static partial class LinuxPeripheralApi
{
    public static List<Win32PeripheralApi.ActiveDeviceAccess> GetActivePrivacyDevices()
    {
        var list = new List<Win32PeripheralApi.ActiveDeviceAccess>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        // 1. Scan /proc/<pid>/fd for active /dev/video* (webcam) and /dev/snd/pcm*c (ALSA mic capture) handles
        try
        {
            foreach (string procDir in Directory.EnumerateDirectories("/proc"))
            {
                string pidStr = Path.GetFileName(procDir);
                if (!int.TryParse(pidStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
                    continue;
                if (pid <= 1 || pid == Environment.ProcessId) continue;

                string fdDir = Path.Combine(procDir, "fd");
                try
                {
                    if (!Directory.Exists(fdDir)) continue;
                    foreach (string fdPath in Directory.EnumerateFileSystemEntries(fdDir))
                    {
                        try
                        {
                            string? target = new FileInfo(fdPath).LinkTarget;
                            if (string.IsNullOrEmpty(target)) continue;

                            string? deviceType = null;
                            if (target.StartsWith("/dev/video", StringComparison.Ordinal))
                            {
                                deviceType = "webcam";
                            }
                            else if (target.StartsWith("/dev/snd/pcm", StringComparison.Ordinal) &&
                                     target.EndsWith('c'))
                            {
                                deviceType = "microphone";
                            }

                            if (deviceType != null)
                            {
                                string exePath = LinuxProcessApi.GetProcessExecutablePath(pid);
                                string appName = File.Exists(Path.Combine(procDir, "comm"))
                                    ? File.ReadAllText(Path.Combine(procDir, "comm")).Trim()
                                    : Path.GetFileName(exePath);

                                // Skip audio daemons themselves (pipewire/pulseaudio/wireplumber) when holding ALSA devices
                                if (deviceType == "microphone" &&
                                    appName is "pipewire" or "pipewire-pulse" or "wireplumber" or "pulseaudio")
                                {
                                    continue;
                                }

                                string key = $"{deviceType}:{exePath}:{pid}";
                                if (seen.Add(key))
                                {
                                    list.Add(new Win32PeripheralApi.ActiveDeviceAccess
                                    {
                                        DeviceType = deviceType,
                                        AppName = string.IsNullOrWhiteSpace(appName) ? $"PID-{pid}" : appName,
                                        ExecutablePath = string.IsNullOrWhiteSpace(exePath) ? appName : exePath,
                                        IsPackaged = false,
                                        LastUsedStart = LinuxProcessApi.GetProcessCreationTimeUtc(pid) ?? DateTime.UtcNow,
                                        IsCurrentlyActive = true
                                    });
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

        // 2. Query PipeWire / PulseAudio active microphone capture streams via `pactl list source-outputs`
        try
        {
            string? pactl = LinuxNetworkApi.FindExecutable("pactl", "/usr/bin/pactl", "/bin/pactl");
            if (pactl != null)
            {
                string output = RunCommandCapture(pactl, 2000, "list", "source-outputs");
                if (!string.IsNullOrWhiteSpace(output))
                {
                    foreach (var micApp in ParsePactlSourceOutputs(output))
                    {
                        string key = $"microphone:{micApp.ExecutablePath}";
                        if (seen.Add(key))
                        {
                            list.Add(micApp);
                        }
                    }
                }
            }
        }
        catch { }

        return list;
    }

    public static List<Win32PeripheralApi.ActiveDeviceAccess> ParsePactlSourceOutputs(string output)
    {
        var results = new List<Win32PeripheralApi.ActiveDeviceAccess>();
        string? currentApp = null;
        string? currentBin = null;
        bool isCorked = false;

        void Flush()
        {
            if (!isCorked && (!string.IsNullOrWhiteSpace(currentApp) || !string.IsNullOrWhiteSpace(currentBin)))
            {
                string app = currentApp ?? currentBin!;
                string bin = currentBin ?? app;
                results.Add(new Win32PeripheralApi.ActiveDeviceAccess
                {
                    DeviceType = "microphone",
                    AppName = app,
                    ExecutablePath = bin,
                    IsPackaged = false,
                    LastUsedStart = DateTime.UtcNow,
                    IsCurrentlyActive = true
                });
            }
            currentApp = null;
            currentBin = null;
            isCorked = false;
        }

        foreach (string rawLine in output.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.StartsWith("Source Output #", StringComparison.OrdinalIgnoreCase))
            {
                Flush();
                continue;
            }

            if (line.StartsWith("Corked:", StringComparison.OrdinalIgnoreCase))
            {
                isCorked = line.Contains("yes", StringComparison.OrdinalIgnoreCase);
            }
            else if (line.StartsWith("application.name =", StringComparison.OrdinalIgnoreCase))
            {
                currentApp = line["application.name =".Length..].Trim().Trim('"');
            }
            else if (line.StartsWith("application.process.binary =", StringComparison.OrdinalIgnoreCase))
            {
                currentBin = line["application.process.binary =".Length..].Trim().Trim('"');
            }
        }

        Flush();
        return results;
    }

    /// <summary>
    /// Enumerates connected Linux keyboard input devices from /proc/bus/input/devices,
    /// formatted with VID_xxxx&amp;PID_xxxx tokens so existing BadUSB vendor heuristics apply identically.
    /// </summary>
    public static List<string> GetConnectedKeyboards()
    {
        try
        {
            if (File.Exists("/proc/bus/input/devices"))
            {
                return ParseProcBusInputKeyboards(File.ReadLines("/proc/bus/input/devices"));
            }
        }
        catch { }

        return new List<string>();
    }

    public static List<string> ParseProcBusInputKeyboards(IEnumerable<string> lines)
    {
        var keyboards = new List<string>();
        string vendor = "0000";
        string product = "0000";
        string bus = "0000";
        string name = string.Empty;
        string handlers = string.Empty;
        string evBits = string.Empty;

        void Flush()
        {
            // A keyboard input device exposes the "kbd" handler or EV bitmask with EV_KEY (0x2) + EV_REP (0x100000)
            bool isKbd = handlers.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                             .Any(h => h.Equals("kbd", StringComparison.OrdinalIgnoreCase));
            if (isKbd && !string.IsNullOrWhiteSpace(name))
            {
                string safeName = name.Replace('\\', '_').Replace('/', '_');
                string deviceId = $@"HID\VID_{vendor.ToUpperInvariant()}&PID_{product.ToUpperInvariant()}\BUS_{bus}_{safeName}";
                keyboards.Add(deviceId);
            }

            vendor = "0000";
            product = "0000";
            bus = "0000";
            name = string.Empty;
            handlers = string.Empty;
            evBits = string.Empty;
        }

        foreach (string raw in lines)
        {
            string line = raw.Trim();
            if (string.IsNullOrEmpty(line))
            {
                Flush();
                continue;
            }

            if (line.StartsWith("I:", StringComparison.Ordinal))
            {
                var m = InputIdRegex().Match(line);
                if (m.Success)
                {
                    bus = m.Groups[1].Value;
                    vendor = m.Groups[2].Value;
                    product = m.Groups[3].Value;
                }
            }
            else if (line.StartsWith("N: Name=", StringComparison.Ordinal))
            {
                name = line["N: Name=".Length..].Trim().Trim('"');
            }
            else if (line.StartsWith("H: Handlers=", StringComparison.Ordinal))
            {
                handlers = line["H: Handlers=".Length..].Trim();
            }
            else if (line.StartsWith("B: EV=", StringComparison.Ordinal))
            {
                evBits = line["B: EV=".Length..].Trim();
            }
        }

        Flush();
        return keyboards;
    }

    public static string? ReadClipboardText()
    {
        bool hasWayland = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY"));
        if (hasWayland)
        {
            string? wlPaste = LinuxNetworkApi.FindExecutable("wl-paste", "/usr/bin/wl-paste", "/bin/wl-paste");
            if (wlPaste != null)
            {
                string text = RunCommandCapture(wlPaste, 1500, "--no-newline");
                if (!string.IsNullOrEmpty(text)) return text;
            }
        }

        if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("DISPLAY")))
        {
            string? xclip = LinuxNetworkApi.FindExecutable("xclip", "/usr/bin/xclip", "/bin/xclip");
            if (xclip != null)
            {
                string text = RunCommandCapture(xclip, 1500, "-o", "-selection", "clipboard");
                if (!string.IsNullOrEmpty(text)) return text;
            }

            string? xsel = LinuxNetworkApi.FindExecutable("xsel", "/usr/bin/xsel", "/bin/xsel");
            if (xsel != null)
            {
                string text = RunCommandCapture(xsel, 1500, "--clipboard", "--output");
                if (!string.IsNullOrEmpty(text)) return text;
            }
        }

        return null;
    }

    public static bool ClearClipboard()
    {
        bool hasWayland = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY"));
        if (hasWayland)
        {
            string? wlCopy = LinuxNetworkApi.FindExecutable("wl-copy", "/usr/bin/wl-copy", "/bin/wl-copy");
            if (wlCopy != null && RunCommandNoOutput(wlCopy, 1500, "--clear"))
                return true;
        }

        if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("DISPLAY")))
        {
            string? xsel = LinuxNetworkApi.FindExecutable("xsel", "/usr/bin/xsel", "/bin/xsel");
            if (xsel != null && RunCommandNoOutput(xsel, 1500, "--clipboard", "--clear"))
                return true;

            string? xclip = LinuxNetworkApi.FindExecutable("xclip", "/usr/bin/xclip", "/bin/xclip");
            if (xclip != null && RunCommandWithEmptyStdin(xclip, 1500, "-i", "-selection", "clipboard"))
                return true;
        }

        return false;
    }

    public static bool LockWorkStation()
    {
        string? loginctl = LinuxNetworkApi.FindExecutable("loginctl", "/usr/bin/loginctl", "/bin/loginctl");
        if (loginctl != null && RunCommandNoOutput(loginctl, 3000, "lock-session"))
            return true;

        string? xdgScreen = LinuxNetworkApi.FindExecutable("xdg-screensaver", "/usr/bin/xdg-screensaver", "/bin/xdg-screensaver");
        if (xdgScreen != null && RunCommandNoOutput(xdgScreen, 3000, "lock"))
            return true;

        string? gnomeScreen = LinuxNetworkApi.FindExecutable("gnome-screensaver-command", "/usr/bin/gnome-screensaver-command");
        if (gnomeScreen != null && RunCommandNoOutput(gnomeScreen, 3000, "-l"))
            return true;

        return false;
    }

    private static string RunCommandCapture(string fileName, int timeoutMs, params string[] args)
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
            if (proc == null) return string.Empty;

            Task<string> outTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> errTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return string.Empty;
            }
            _ = errTask.GetAwaiter().GetResult();
            return proc.ExitCode == 0 ? outTask.GetAwaiter().GetResult() : string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static bool RunCommandNoOutput(string fileName, int timeoutMs, params string[] args)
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
            if (proc == null) return false;
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return false;
            }
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool RunCommandWithEmptyStdin(string fileName, int timeoutMs, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (string a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc == null) return false;
            proc.StandardInput.Close();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return false;
            }
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    [GeneratedRegex(@"Bus=([0-9a-fA-F]+)\s+Vendor=([0-9a-fA-F]+)\s+Product=([0-9a-fA-F]+)", RegexOptions.IgnoreCase)]
    private static partial Regex InputIdRegex();
}
