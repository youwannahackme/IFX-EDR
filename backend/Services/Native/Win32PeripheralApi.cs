using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static class Win32PeripheralApi
{
    #region Win32 P/Invokes
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll")]
    private static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll")]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("user32.dll", EntryPoint = "LockWorkStation")]
    private static extern bool NativeLockWorkStation();

    public static bool LockWorkStation()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxPeripheralApi.LockWorkStation();
        }

        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            return NativeLockWorkStation();
        }
        catch
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RAWINPUTDEVICELIST
    {
        public IntPtr hDevice;
        public uint dwType; // RIM_TYPEMOUSE = 0, RIM_TYPEKEYBOARD = 1, RIM_TYPEHID = 2
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetRawInputDeviceList(
        [In, Out] RAWINPUTDEVICELIST[]? pRawInputDeviceList,
        ref uint puiNumDevices,
        uint cbSize);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetRawInputDeviceInfo(
        IntPtr hDevice,
        uint uiCommand,
        StringBuilder? pData,
        ref uint pcbSize);

    private const uint RIDI_DEVICENAME = 0x20000007;
    private const uint RIM_TYPEKEYBOARD = 1;
    private const uint CF_UNICODETEXT = 13;
    #endregion

    #region Webcam & Microphone ConsentStore Inspection
    public class ActiveDeviceAccess
    {
        public string DeviceType { get; set; } = string.Empty; // "webcam" or "microphone"
        public string AppName { get; set; } = string.Empty;
        public string ExecutablePath { get; set; } = string.Empty;
        public bool IsPackaged { get; set; }
        public DateTime LastUsedStart { get; set; }
        public bool IsCurrentlyActive { get; set; }
    }

    public static List<ActiveDeviceAccess> GetActivePrivacyDevices()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxPeripheralApi.GetActivePrivacyDevices();
        }

        var list = new List<ActiveDeviceAccess>();
        if (!OperatingSystem.IsWindows()) return list;
        CheckConsentStore("webcam", list);
        CheckConsentStore("microphone", list);
        return list;
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void CheckConsentStore(string deviceName, List<ActiveDeviceAccess> results)
    {
        string subKeyPath = $@"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{deviceName}";

        try
        {
            using var rootKey = Registry.CurrentUser.OpenSubKey(subKeyPath);
            if (rootKey == null) return;

            // 1. Check NonPackaged desktop apps (classic .exe)
            using var nonPackagedKey = rootKey.OpenSubKey("NonPackaged");
            if (nonPackagedKey != null)
            {
                foreach (var appSubKeyName in nonPackagedKey.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = nonPackagedKey.OpenSubKey(appSubKeyName);
                        if (appKey == null) continue;

                        long startVal = Convert.ToInt64(appKey.GetValue("LastUsedTimeStart") ?? 0L);
                        long stopVal = Convert.ToInt64(appKey.GetValue("LastUsedTimeStop") ?? 0L);

                        bool isActive = startVal > 0 && (stopVal == 0 || startVal > stopVal);
                        if (isActive)
                        {
                            string rawPath = appSubKeyName.Replace('#', '\\');
                            string exeName = Path.GetFileName(rawPath);

                            DateTime startTime = DateTime.MinValue;
                            try { startTime = DateTime.FromFileTimeUtc(startVal); } catch { }

                            results.Add(new ActiveDeviceAccess
                            {
                                DeviceType = deviceName,
                                AppName = string.IsNullOrEmpty(exeName) ? appSubKeyName : exeName,
                                ExecutablePath = rawPath,
                                IsPackaged = false,
                                LastUsedStart = startTime,
                                IsCurrentlyActive = true
                            });
                        }
                    }
                    catch { }
                }
            }

            // 2. Check Packaged UWP/Store apps
            foreach (var subKeyName in rootKey.GetSubKeyNames())
            {
                if (subKeyName.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase)) continue;

                try
                {
                    using var uwpKey = rootKey.OpenSubKey(subKeyName);
                    if (uwpKey == null) continue;

                    long startVal = Convert.ToInt64(uwpKey.GetValue("LastUsedTimeStart") ?? 0L);
                    long stopVal = Convert.ToInt64(uwpKey.GetValue("LastUsedTimeStop") ?? 0L);

                    bool isActive = startVal > 0 && (stopVal == 0 || startVal > stopVal);
                    if (isActive)
                    {
                        DateTime startTime = DateTime.MinValue;
                        try { startTime = DateTime.FromFileTimeUtc(startVal); } catch { }

                        results.Add(new ActiveDeviceAccess
                        {
                            DeviceType = deviceName,
                            AppName = subKeyName,
                            ExecutablePath = subKeyName,
                            IsPackaged = true,
                            LastUsedStart = startTime,
                            IsCurrentlyActive = true
                        });
                    }
                }
                catch { }
            }
        }
        catch { }
    }
    #endregion

    #region Raw Input Keyboards (BadUSB Detection)
    public static List<string> GetConnectedKeyboards()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxPeripheralApi.GetConnectedKeyboards();
        }

        var keyboards = new List<string>();
        if (!OperatingSystem.IsWindows()) return keyboards;
        uint deviceCount = 0;
        uint structSize = (uint)Marshal.SizeOf<RAWINPUTDEVICELIST>();

        uint res = GetRawInputDeviceList(null, ref deviceCount, structSize);
        if (deviceCount == 0) return keyboards;

        var devices = new RAWINPUTDEVICELIST[deviceCount];
        res = GetRawInputDeviceList(devices, ref deviceCount, structSize);
        if (res == uint.MaxValue || res == 0) return keyboards;

        foreach (var dev in devices)
        {
            if (dev.dwType == RIM_TYPEKEYBOARD)
            {
                uint nameLength = 0;
                GetRawInputDeviceInfo(dev.hDevice, RIDI_DEVICENAME, null, ref nameLength);
                if (nameLength > 0)
                {
                    var sb = new StringBuilder((int)nameLength);
                    GetRawInputDeviceInfo(dev.hDevice, RIDI_DEVICENAME, sb, ref nameLength);
                    keyboards.Add(sb.ToString());
                }
                else
                {
                    keyboards.Add(dev.hDevice.ToString());
                }
            }
        }

        return keyboards;
    }

    public record KeyboardDeviceInfo(
        string DeviceId,
        string VendorName,
        bool IsSuspiciousMicrocontroller,
        string RiskLevel,
        string Confidence,
        string Details);

    public record KeystrokeBurstAnalysis(
        bool IsRapidInjectionDetected,
        double AverageIntervalMs,
        int KeystrokeCount,
        string Confidence,
        string Details);

    public const string LiveKeystrokeMonitoringStatus = "NOT_IMPLEMENTED_VID_PID_ENUMERATION_ONLY";

    private static readonly Queue<DateTime> _recentKeystrokes = new();
    private static DateTime _lastKeystrokeTimestamp = DateTime.MinValue;
    private static readonly object _keystrokeLock = new();

    public static void ResetKeystrokeHistory()
    {
        lock (_keystrokeLock)
        {
            _recentKeystrokes.Clear();
            _lastKeystrokeTimestamp = DateTime.MinValue;
        }
    }

    /// <summary>
    /// Offline/simulation timing heuristic utility.
    /// NOTE: SysGuard intentionally does NOT install a covert global WH_KEYBOARD_LL hook;
    /// live BadUSB telemetry is limited to USB HID VID/PID enumeration.
    /// </summary>
    public static KeystrokeBurstAnalysis RecordKeystrokeSample(DateTime timestamp)
    {
        lock (_keystrokeLock)
        {
            // Reset burst window on > 1500ms pause OR non-monotonic (out-of-order) timestamp
            if (_recentKeystrokes.Count > 0)
            {
                double deltaMs = (timestamp - _lastKeystrokeTimestamp).TotalMilliseconds;
                if (deltaMs > 1500.0 || deltaMs < 0.0)
                {
                    _recentKeystrokes.Clear();
                }
            }

            _recentKeystrokes.Enqueue(timestamp);
            _lastKeystrokeTimestamp = timestamp;
            while (_recentKeystrokes.Count > 40)
            {
                _recentKeystrokes.Dequeue();
            }

            if (_recentKeystrokes.Count >= 15)
            {
                DateTime first = _recentKeystrokes.Peek();
                double totalMs = (_lastKeystrokeTimestamp - first).TotalMilliseconds;
                double avgInterval = totalMs / (_recentKeystrokes.Count - 1);

                if (avgInterval >= 0.0 && avgInterval < 18.0)
                {
                    return new KeystrokeBurstAnalysis(
                        true,
                        avgInterval,
                        _recentKeystrokes.Count,
                        "Heuristic_Behavioral_Indicator",
                        $"Heuristic timing anomaly: {_recentKeystrokes.Count} inputs at {avgInterval:F1}ms average interval (< 18ms threshold). Heuristic evidence of automated HID input (BadUSB, macro, or USB barcode scanner) — not definitive proof of malicious firmware.");
                }
            }

            return new KeystrokeBurstAnalysis(
                false,
                0,
                _recentKeystrokes.Count,
                "Normal_Human_Typing",
                "Keystroke intervals consistent with manual human physical interaction");
        }
    }

    public static KeyboardDeviceInfo AnalyzeKeyboardDevice(string deviceId)
    {
        string upper = deviceId.ToUpperInvariant();
        string vendor = "Standard HID Peripheral";
        bool isSuspicious = false;
        string risk = "Low";
        string confidence = "Benign";
        string details = "Standard peripheral descriptor";

        // 1. Dual-Use Development Platforms & Programmable Microcontrollers
        // Note: These are legitimate engineering tools (NOT confirmed attack hardware).
        if (upper.Contains("VID_16C0") && (upper.Contains("PID_05DF") || upper.Contains("PID_0478")))
        {
            vendor = "Van Ooijen Technische / Teensy (V-USB)";
            isSuspicious = false;
            risk = "Informational";
            confidence = "DualUseMicrocontroller";
            details = "Dual-use programmable microcontroller (V-USB/Teensy). Legitimate development board; monitor for automated keystroke injection bursts.";
        }
        else if (upper.Contains("VID_2341") || upper.Contains("VID_1B4F"))
        {
            vendor = "Arduino SA / SparkFun Pro Micro";
            isSuspicious = false;
            risk = "Informational";
            confidence = "DualUseMicrocontroller";
            details = "Dual-use programmable development board (ATmega32U4). Legitimate developer hardware; passive behavioral monitoring active.";
        }
        else if (upper.Contains("VID_2E8A"))
        {
            vendor = "Raspberry Pi Ltd (RP2040)";
            isSuspicious = false;
            risk = "Informational";
            confidence = "DualUseMicrocontroller";
            details = "Dual-use RP2040 / Pico microcontroller. Standard development platform; monitored via keystroke timing heuristics.";
        }
        // 2. Authoritative Commercial Vendor Identifiers (USB-IF Registered)
        else if (upper.Contains("VID_046D"))
        {
            vendor = "Logitech Inc.";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_045E"))
        {
            vendor = "Microsoft Corporation";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_03F0"))
        {
            vendor = "HP Inc.";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_413C"))
        {
            vendor = "Dell Computer Corp.";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_1532"))
        {
            vendor = "Razer Inc.";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_1B1C"))
        {
            vendor = "Corsair Memory";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_17EF"))
        {
            vendor = "Lenovo Group";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_05AC"))
        {
            vendor = "Apple Inc.";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial peripheral manufacturer";
        }
        else if (upper.Contains("VID_1189"))
        {
            // USB-IF official vendor registry: VID 0x1189 is Acer Communications & Multimedia
            vendor = "Acer Communications & Multimedia";
            risk = "Low";
            confidence = "VerifiedCommercial";
            details = "USB-IF certified commercial manufacturer (Acer/BenQ Peripherals)";
        }
        // 3. Commercial USB Barcode / RFID Scanners (Emulate HID Keyboards, Emit Rapid Bursts)
        else if (upper.Contains("VID_05E0"))
        {
            vendor = "Zebra Technologies / Symbol Technologies";
            risk = "Low";
            confidence = "CommercialBarcodeScanner";
            details = "Commercial HID barcode scanner. Emulates rapid keyboard bursts during normal scanning operations.";
        }
        else if (upper.Contains("VID_0C2E"))
        {
            vendor = "Honeywell Scanning & Mobility (Metrologic)";
            risk = "Low";
            confidence = "CommercialBarcodeScanner";
            details = "Commercial optical barcode reader. High-speed HID character stream expected during tag decoding.";
        }
        else if (upper.Contains("VID_05F9"))
        {
            vendor = "Datalogic Scanning Inc.";
            risk = "Low";
            confidence = "CommercialBarcodeScanner";
            details = "Commercial barcode reader peripheral. Dual-use HID input device.";
        }

        return new KeyboardDeviceInfo(deviceId, vendor, isSuspicious, risk, confidence, details);
    }
    #endregion

    #region Clipboard Credential Wiper
    public static string? ReadClipboardText()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxPeripheralApi.ReadClipboardText();
        }

        if (!OperatingSystem.IsWindows()) return null;
        if (!OpenClipboard(IntPtr.Zero)) return null;

        try
        {
            IntPtr hData = GetClipboardData(CF_UNICODETEXT);
            if (hData == IntPtr.Zero) return null;

            IntPtr pText = GlobalLock(hData);
            if (pText == IntPtr.Zero) return null;

            try
            {
                return Marshal.PtrToStringUni(pText);
            }
            finally
            {
                GlobalUnlock(hData);
            }
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseClipboard();
        }
    }

    public static bool ClearClipboard()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxPeripheralApi.ClearClipboard();
        }

        if (!OperatingSystem.IsWindows()) return false;
        if (!OpenClipboard(IntPtr.Zero)) return false;

        try
        {
            return EmptyClipboard();
        }
        finally
        {
            CloseClipboard();
        }
    }

    public class ClipboardThreatAnalysis
    {
        public bool ContainsSensitiveData { get; set; }
        public string ThreatType { get; set; } = string.Empty; // PRIVATE_KEY, SEED_PHRASE, API_TOKEN, CRYPTO_ADDRESS
        public string MaskedSnippet { get; set; } = string.Empty;
    }

    private static readonly Regex PrivateKeyRegex = new(
        @"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex ApiTokenRegex = new(
        @"(?:AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{50,}|glpat-[a-zA-Z0-9_\-]{20,}|sk-proj-[a-zA-Z0-9_\-]{20,}|sk-[a-zA-Z0-9]{20,}|xox[baprs]-[a-zA-Z0-9-]{20,})",
        RegexOptions.Compiled);

    private static readonly Regex CryptoAddressRegex = new(
        @"(?:^|[\s""':=])(0x[a-fA-F0-9]{40}|bc1[a-z0-9]{38,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})(?:$|[\s""';,.])",
        RegexOptions.Compiled);

    // Common English stopwords that are NOT in the official English BIP39 2048-word list
    private static readonly HashSet<string> NonBip39Stopwords = new(StringComparer.OrdinalIgnoreCase)
    {
        "the", "and", "for", "with", "that", "this", "from", "your", "have", "will", "what",
        "when", "where", "there", "their", "them", "they", "been", "were", "was", "are", "not",
        "but", "you", "our", "his", "her", "she", "him", "its", "into", "onto", "over", "under",
        "would", "could", "should", "please", "hello", "thanks", "meeting", "project", "because",
        "through", "between", "after", "before", "while", "during", "going", "doing", "being"
    };

    // High-signal subset of official BIP39 words used to distinguish mnemonic phrases from prose
    private static readonly HashSet<string> Bip39IndicatorWords = new(StringComparer.Ordinal)
    {
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
        "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "action",
        "actor", "actual", "adapt", "address", "adjust", "admit", "adult", "advance", "advice", "aerobic",
        "affair", "afford", "afraid", "again", "agent", "agree", "ahead", "airport", "aisle", "alarm",
        "album", "alcohol", "alert", "alien", "almost", "alone", "alpha", "already", "alter", "always",
        "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle",
        "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique", "anxiety", "apart",
        "apology", "appear", "apple", "approve", "april", "arch", "arctic", "area", "arena", "argue",
        "armor", "army", "around", "arrange", "arrest", "arrive", "arrow", "artist", "artwork", "aspect",
        "assault", "asset", "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude",
        "attract", "auction", "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
        "avoid", "awake", "aware", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon",
        "badge", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
        "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "become", "beef",
        "behave", "behind", "believe", "below", "belt", "bench", "benefit", "best", "betray", "better",
        "beyond", "bicycle", "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
        "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood", "blossom", "blouse",
        "blue", "blur", "blush", "board", "boat", "body", "boil", "bomb", "bone", "bonus",
        "book", "boost", "border", "boring", "borrow", "boss", "bottom", "bounce", "box", "boy",
        "bracket", "brain", "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
        "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother", "brown", "brush",
        "bubble", "buddy", "budget", "buffalo", "build", "bulb", "bulk", "bullet", "bundle", "bunker",
        "burden", "burger", "burst", "bus", "business", "busy", "butter", "buyer", "buzz", "cabbage",
        "cabin", "cable", "cactus", "cage", "cake", "call", "calm", "camera", "camp", "canal",
        "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable", "capital", "captain", "car",
        "carbon", "card", "cargo", "carpet", "carry", "cart", "case", "cash", "casino", "castle",
        "casual", "cat", "catalog", "catch", "category", "cattle", "caught", "cause", "caution", "cave",
        "ceiling", "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk", "champion",
        "change", "chaos", "chapter", "charge", "chase", "chat", "cheap", "check", "cheese", "chef",
        "cherry", "chest", "chicken", "chief", "child", "chimney", "choice", "choose", "chronic", "chuckle",
        "chunk", "churn", "cigar", "cinnamon", "circle", "citizen", "city", "civil", "claim", "clap",
        "clarify", "claw", "clay", "clean", "clerk", "clever", "click", "client", "cliff", "climb",
        "clinic", "clip", "clock", "clog", "close", "cloth", "cloud", "clown", "club", "clump",
        "cluster", "clutch", "coach", "coast", "coconut", "code", "coffee", "coil", "coin", "collect",
        "color", "column", "combine", "come", "comfort", "comic", "common", "company", "concert", "conduct",
        "confirm", "congress", "connect", "consider", "control", "convince", "cook", "cool", "copper", "copy",
        "coral", "core", "corn", "correct", "cost", "cotton", "couch", "country", "couple", "course",
        "cousin", "cover", "coyote", "crack", "cradle", "craft", "cram", "crane", "crash", "crater",
        "crawl", "crazy", "cream", "credit", "creek", "crew", "cricket", "crime", "crisp", "critic",
        "crop", "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch", "crush",
        "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious", "current", "curtain", "curve",
        "cushion", "custom", "cute", "cycle", "dad", "damage", "damp", "dance", "danger", "daring",
        "dash", "daughter", "dawn", "day", "deal", "debate", "debris", "decade", "december", "decide",
        "decline", "decorate", "decrease", "deer", "defense", "define", "defy", "degree", "delay", "deliver",
        "demand", "demise", "denial", "dentist", "deny", "depart", "depend", "deposit", "depth", "deputy",
        "derive", "describe", "desert", "design", "desk", "despair", "destroy", "detail", "detect", "develop",
        "device", "devote", "diagram", "dial", "diamond", "diary", "dice", "diesel", "diet", "differ",
        "digital", "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover", "disease",
        "dish", "dismiss", "disorder", "display", "distance", "divert", "divide", "divorce", "dizzy", "doctor",
        "document", "dog", "doll", "dolphin", "domain", "donate", "donkey", "donor", "door", "dose",
        "double", "dove", "draft", "dragon", "drama", "drastic", "draw", "dream", "dress", "drift",
        "drill", "drink", "drip", "drive", "drop", "drum", "dry", "duck", "dumb", "dune",
        "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager", "eagle", "early", "earn",
        "earth", "easily", "east", "easy", "echo", "ecology", "economy", "edge", "edit", "educate",
        "effort", "egg", "eight", "either", "elbow", "elder", "electric", "elegant", "element", "elephant",
        "elevator", "elite", "else", "embark", "embody", "embrace", "emerge", "emotion", "employ", "empower",
        "empty", "enable", "enact", "end", "endless", "endorse", "enemy", "energy", "enforce", "engage",
        "engine", "enhance", "enjoy", "enlist", "enough", "enrich", "enroll", "ensure", "enter", "entire",
        "entry", "envelope", "episode", "equal", "equip", "era", "erase", "erode", "erosion", "error",
        "erupt", "escape", "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil", "evoke",
        "evolve", "exact", "example", "excess", "exchange", "excite", "exclude", "excuse", "execute", "exercise",
        "exhaust", "exhibit", "exile", "exist", "exit", "exotic", "expand", "expect", "expire", "explain",
        "expose", "express", "extend", "extra", "eye", "eyebrow", "fabric", "face", "faculty", "fade",
        "faint", "faith", "fall", "false", "fame", "family", "famous", "fan", "fancy", "fantasy",
        "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault", "favorite", "feature", "february",
        "federal", "fee", "feed", "feel", "female", "fence", "festival", "fetch", "fever", "few",
        "fiber", "fiction", "field", "figure", "file", "film", "filter", "final", "find", "fine",
        "finger", "finish", "fire", "firm", "first", "fiscal", "fish", "fit", "fitness", "fix",
        "flag", "flame", "flash", "flat", "flavor", "flee", "flight", "flip", "float", "flock",
        "floor", "flower", "fluid", "flush", "fly", "foam", "focus", "fog", "foil", "fold",
        "follow", "food", "foot", "force", "forest", "forget", "fork", "fortune", "forum", "forward",
        "fossil", "foster", "found", "fox", "fragile", "frame", "frequent", "fresh", "friend", "fringe",
        "frog", "front", "frost", "frown", "frozen", "fruit", "fuel", "fun", "funny", "furnace",
        "fury", "future", "gadget", "gain", "galaxy", "gallery", "game", "gap", "garage", "garbage",
        "garden", "garlic", "garment", "gas", "gasp", "gate", "gather", "gauge", "gaze", "general",
        "genius", "genre", "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giggle", "ginger",
        "giraffe", "girl", "give", "glad", "glance", "glare", "glass", "glide", "glimpse", "globe",
        "gloom", "glory", "glove", "glow", "glue", "goat", "goddess", "gold", "good", "goose",
        "gorilla", "gospel", "gossip", "govern", "gown", "grab", "grace", "grain", "grant", "grape",
        "grass", "gravity", "great", "green", "grid", "grief", "grit", "grocery", "group", "grow",
        "grunt", "guard", "guess", "guide", "guilt", "guitar", "gun", "gym", "habit", "hair",
        "half", "hammer", "hamster", "hand", "happy", "harbor", "hard", "harsh", "harvest", "hat",
        "have", "hawk", "hazard", "head", "health", "heart", "heavy", "hedgehog", "height", "hello",
        "helmet", "help", "hen", "hero", "hidden", "high", "hill", "hint", "hip", "hire",
        "history", "hobby", "hockey", "hold", "hole", "holiday", "hollow", "home", "honey", "hood",
        "hope", "horn", "horror", "horse", "hospital", "host", "hotel", "hour", "hover", "hub",
        "huge", "human", "humble", "humor", "hundred", "hungry", "hunt", "hurdle", "hurry", "hurt",
        "husband", "hybrid", "ice", "icon", "idea", "identify", "idle", "ignore", "ill", "illegal",
        "illness", "image", "imitate", "immense", "immune", "impact", "impose", "improve", "impulse", "inch",
        "include", "income", "increase", "index", "indicate", "indoor", "industry", "infant", "inflict", "inform",
        "inhale", "inherit", "initial", "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry",
        "insane", "insect", "inside", "inspire", "install", "intact", "interest", "into", "invest", "invite",
        "involve", "iron", "island", "isolate", "issue", "item", "ivory", "jacket", "jaguar", "jar",
        "jazz", "jealous", "jeans", "jelly", "jewel", "job", "join", "joke", "journey", "joy",
        "judge", "juice", "jump", "jungle", "junior", "junk", "just", "kangaroo", "keen", "keep",
        "ketchup", "key", "kick", "kid", "kidney", "kind", "kingdom", "kiss", "kit", "kitchen",
        "kite", "kitten", "kiwi", "knee", "knife", "knock", "know", "lab", "label", "labor",
        "ladder", "lady", "lake", "lamp", "language", "laptop", "large", "later", "latin", "laugh",
        "laundry", "lava", "law", "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn",
        "leave", "lecture", "left", "leg", "legal", "legend", "leisure", "lemon", "lend", "length",
        "lens", "leopard", "lesson", "letter", "level", "liar", "liberty", "library", "license", "life",
        "lift", "light", "like", "limb", "limit", "link", "lion", "liquid", "list", "little",
        "live", "lizard", "load", "loan", "lobster", "local", "lock", "logic", "lonely", "long",
        "loop", "lottery", "loud", "lounge", "love", "loyal", "lucky", "luggage", "lumber", "lunar",
        "lunch", "luxury", "lyrics", "machine", "mad", "magic", "magnet", "maid", "mail", "main",
        "major", "make", "mammal", "man", "manage", "mandate", "mango", "mansion", "manual", "maple",
        "marble", "march", "margin", "marine", "market", "marriage", "mask", "mass", "master", "match",
        "material", "math", "matrix", "matter", "maximum", "maze", "meadow", "mean", "measure", "meat",
        "mechanic", "medal", "media", "melody", "melt", "member", "memory", "mention", "menu", "mercy",
        "merge", "merit", "merry", "mesh", "message", "metal", "method", "middle", "midnight", "milk",
        "million", "mimic", "mind", "minimum", "minor", "minute", "miracle", "mirror", "misery", "miss",
        "mistake", "mix", "mixed", "mixture", "mobile", "model", "modify", "mom", "moment", "monitor",
        "monkey", "monster", "month", "moon", "moral", "more", "morning", "mosquito", "mother", "motion",
        "motor", "mountain", "mouse", "move", "movie", "much", "muffin", "mule", "multiply", "muscle",
        "museum", "mushroom", "music", "must", "mutual", "myself", "mystery", "myth", "naive", "name",
        "napkin", "narrow", "nasty", "nation", "nature", "near", "neck", "need", "negative", "neglect",
        "neither", "nephew", "nerve", "nest", "net", "network", "neutral", "never", "news", "next",
        "nice", "night", "noble", "noise", "nominee", "noodle", "normal", "north", "nose", "notable",
        "note", "nothing", "notice", "novel", "now", "nuclear", "number", "nurse", "nut", "oak",
        "obey", "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean", "october",
        "odor", "off", "offer", "office", "often", "oil", "okay", "old", "olive", "olympic",
        "omit", "once", "one", "onion", "online", "only", "open", "opera", "opinion", "oppose",
        "option", "orange", "orbit", "orchard", "order", "ordinary", "organ", "orient", "original", "orphan",
        "ostrich", "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over", "own",
        "owner", "oxygen", "oyster", "ozone", "pact", "paddle", "page", "pair", "palace", "palm",
        "panda", "panel", "panic", "panther", "paper", "parade", "parent", "park", "parrot", "party",
        "pass", "patch", "path", "patient", "patrol", "pattern", "pause", "pave", "payment", "peace",
        "peanut", "pear", "peasant", "pelican", "pen", "penalty", "pencil", "people", "pepper", "perfect",
        "permit", "person", "pet", "phone", "photo", "phrase", "physical", "piano", "picnic", "picture",
        "piece", "pig", "pigeon", "pill", "pilot", "pink", "pioneer", "pipe", "pistol", "pitch",
        "pizza", "place", "planet", "plastic", "plate", "play", "please", "pledge", "pluck", "plug",
        "plunge", "poem", "poet", "point", "polar", "pole", "police", "pond", "pony", "pool",
        "popular", "portion", "position", "possible", "post", "potato", "pottery", "poverty", "powder", "power",
        "practice", "praise", "predict", "prefer", "prepare", "present", "pretty", "prevent", "price", "pride",
        "primary", "print", "priority", "prison", "private", "prize", "problem", "process", "produce", "profit",
        "program", "project", "promote", "proof", "property", "prosper", "protect", "proud", "provide", "public",
        "pudding", "pull", "pulp", "pulse", "pumpkin", "punch", "pupil", "puppy", "purchase", "purity",
        "purpose", "purse", "push", "put", "puzzle", "pyramid", "quality", "quantum", "quarter", "question",
        "quick", "quit", "quiz", "quote", "rabbit", "raccoon", "race", "rack", "radar", "radio",
        "rail", "rain", "raise", "rally", "ramp", "ranch", "random", "range", "rapid", "rare",
        "rate", "rather", "raven", "raw", "razor", "ready", "real", "reason", "rebel", "rebuild",
        "recall", "receive", "recipe", "record", "recycle", "reduce", "reflect", "reform", "refuse", "region",
        "regret", "regular", "reject", "relax", "release", "relief", "rely", "remain", "remember", "remind",
        "remove", "render", "renew", "rent", "reopen", "repair", "repeat", "replace", "report", "require",
        "rescue", "resemble", "resist", "resource", "response", "result", "retire", "retreat", "return", "reunion",
        "reveal", "review", "reward", "rhythm", "rib", "ribbon", "rice", "rich", "ride", "ridge",
        "rifle", "right", "rigid", "ring", "riot", "ripple", "risk", "ritual", "rival", "river",
        "road", "roast", "robot", "robust", "rocket", "romance", "roof", "rookie", "room", "rose",
        "rotate", "rough", "round", "route", "royal", "rubber", "rude", "rug", "rule", "run",
        "runway", "rural", "sad", "saddle", "sadness", "safe", "sail", "salad", "salmon", "salon",
        "salt", "salute", "same", "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save",
        "say", "scale", "scan", "scare", "scatter", "scene", "scheme", "school", "science", "scissors",
        "scorpion", "scout", "scrap", "screen", "script", "scrub", "sea", "search", "season", "seat",
        "second", "secret", "section", "security", "seed", "seek", "segment", "select", "sell", "seminar",
        "senior", "sense", "sentence", "series", "service", "session", "settle", "setup", "seven", "shadow",
        "shaft", "shallow", "share", "shed", "shell", "sheriff", "shield", "shift", "shine", "ship",
        "shiver", "shock", "shoe", "shoot", "shop", "short", "shoulder", "shove", "shrimp", "shrug",
        "shuffle", "shy", "sibling", "sick", "side", "siege", "sight", "sign", "silent", "silk",
        "silly", "silver", "similar", "simple", "since", "sing", "siren", "sister", "situate", "six",
        "size", "skate", "sketch", "ski", "skill", "skin", "skirt", "skull", "slab", "slam",
        "sleep", "slender", "slice", "slide", "slight", "slim", "slogan", "slot", "slow", "slush",
        "small", "smart", "smile", "smoke", "smooth", "snack", "snake", "snap", "sniff", "snow",
        "soap", "soccer", "social", "sock", "soda", "soft", "solar", "soldier", "solid", "solution",
        "solve", "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup", "source",
        "south", "space", "spare", "spatial", "spawn", "speak", "special", "speed", "spell", "spend",
        "sphere", "spice", "spider", "spike", "spin", "spirit", "split", "spoil", "sponsor", "spoon",
        "sport", "spot", "spray", "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable",
        "stadium", "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay", "steak",
        "steel", "stem", "step", "stereo", "stick", "still", "sting", "stock", "stomach", "stone",
        "stool", "story", "stove", "strategy", "street", "strike", "strong", "struggle", "student", "stuff",
        "stumble", "style", "subject", "submit", "subway", "success", "such", "sudden", "suffer", "sugar",
        "suggest", "suit", "summer", "sun", "sunny", "sunset", "super", "supply", "supreme", "sure",
        "surface", "surge", "surprise", "surround", "survey", "suspect", "sustain", "swallow", "swamp", "swap",
        "swarm", "swear", "sweet", "swift", "swim", "swing", "switch", "sword", "symbol", "symptom",
        "syrup", "system", "table", "tackle", "tag", "tail", "talent", "talk", "tank", "tape",
        "target", "task", "taste", "tattoo", "taxi", "teach", "team", "tell", "ten", "tenant",
        "tennis", "tent", "term", "test", "text", "thank", "that", "theme", "then", "theory",
        "there", "they", "thing", "this", "thought", "three", "thrive", "throw", "thumb", "thunder",
        "ticket", "tide", "tiger", "tilt", "timber", "time", "tiny", "tip", "tired", "tissue",
        "title", "toast", "tobacco", "today", "toddler", "toe", "together", "toilet", "token", "tomato",
        "tomorrow", "tone", "tongue", "tonight", "tool", "tooth", "top", "topic", "topple", "torch",
        "tornado", "tortoise", "toss", "total", "tourist", "toward", "tower", "town", "toy", "track",
        "trade", "traffic", "tragic", "train", "transfer", "trap", "trash", "travel", "tray", "treat",
        "tree", "trend", "trial", "tribe", "trick", "trigger", "trim", "trip", "trophy", "trouble",
        "truck", "true", "truly", "trumpet", "trust", "truth", "try", "tube", "tuition", "tumble",
        "tuna", "tunnel", "turkey", "turn", "turtle", "twelve", "twenty", "twice", "twin", "twist",
        "two", "type", "typical", "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under",
        "undo", "unfair", "unfold", "unhappy", "uniform", "unique", "unit", "universe", "unknown", "unlock",
        "until", "unusual", "unveil", "update", "upgrade", "uphold", "upon", "upper", "upset", "urban",
        "urge", "usage", "use", "used", "useful", "useless", "usual", "utility", "vacant", "vacuum",
        "vague", "valid", "valley", "valve", "van", "vanish", "vapor", "various", "vast", "vault",
        "vehicle", "velvet", "vendor", "venture", "venue", "verb", "verify", "version", "very", "vessel",
        "veteran", "viable", "vibrant", "vicious", "victory", "video", "view", "village", "vintage", "violin",
        "virtual", "virus", "visa", "visit", "visual", "vital", "vivid", "vocal", "voice", "void",
        "volcano", "volume", "vote", "voyage", "wage", "wagon", "wait", "walk", "wall", "walnut",
        "want", "warfare", "warm", "warrior", "wash", "wasp", "waste", "water", "wave", "way",
        "wealth", "weapon", "wear", "weasel", "weather", "web", "wedding", "weekend", "weird", "welcome",
        "west", "wet", "whale", "what", "wheat", "wheel", "when", "where", "whip", "whisper",
        "wide", "width", "wife", "wild", "will", "win", "window", "wine", "wing", "wink",
        "winner", "winter", "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman", "wonder",
        "wood", "wool", "word", "work", "world", "worry", "worth", "wrap", "wreck", "wrestle",
        "wrist", "write", "wrong", "yard", "year", "yellow", "you", "young", "youth", "zebra",
        "zero", "zone", "zoo"
    };

    /// <summary>
    /// Privacy-preserving clipboard secret classifier.
    /// NEVER emits raw secret words, prefixes, or suffixes in MaskedSnippet/logs/UI.
    /// </summary>
    public static ClipboardThreatAnalysis AnalyzeClipboardContent(string text)
    {
        var result = new ClipboardThreatAnalysis();
        if (string.IsNullOrWhiteSpace(text)) return result;

        string trimmed = text.Trim();

        // 1. Private keys (PEM / OpenSSH / Encrypted / PGP)
        if (PrivateKeyRegex.IsMatch(trimmed))
        {
            result.ContainsSensitiveData = true;
            result.ThreatType = "PRIVATE_KEY";
            result.MaskedSnippet = "[REDACTED: Private Key block detected in clipboard]";
            return result;
        }

        // 2. High-privilege API Tokens / Secrets (AWS, GitHub, GitLab, OpenAI sk- / sk-proj-, Slack)
        if (ApiTokenRegex.IsMatch(trimmed))
        {
            result.ContainsSensitiveData = true;
            result.ThreatType = "API_TOKEN";
            result.MaskedSnippet = "[REDACTED: Cloud/API credential token detected in clipboard]";
            return result;
        }

        // 3. Candidate BIP39 Mnemonic Seed Phrases (strictly lowercase 3-8 letter words, zero prose stopwords, >=75% BIP39 indicator match)
        var words = trimmed.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        if (words.Length is 12 or 24 &&
            words.All(w => w.Length is >= 3 and <= 8 && w.All(c => c is >= 'a' and <= 'z')) &&
            !words.Any(w => NonBip39Stopwords.Contains(w)))
        {
            int bip39Matches = words.Count(w => Bip39IndicatorWords.Contains(w));
            int threshold = words.Length == 12 ? 9 : 18;
            if (bip39Matches >= threshold)
            {
                result.ContainsSensitiveData = true;
                result.ThreatType = "BIP39_SEED_PHRASE";
                result.MaskedSnippet = $"[REDACTED: Candidate {words.Length}-word mnemonic seed phrase detected in clipboard]";
                return result;
            }
        }

        // 4. Crypto Wallets (never emit address fragments in logs/UI)
        var cryptoMatch = CryptoAddressRegex.Match(trimmed);
        if (cryptoMatch.Success && trimmed.Length < 120)
        {
            result.ContainsSensitiveData = true;
            result.ThreatType = "CRYPTO_ADDRESS";
            result.MaskedSnippet = "[REDACTED: Cryptocurrency wallet address detected in clipboard]";
            return result;
        }

        return result;
    }
    #endregion
}
