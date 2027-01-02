using System.Runtime.InteropServices;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static class Win32DnsApi
{
    public const int DnsFreeFlat = 0;

    [StructLayout(LayoutKind.Sequential)]
    public struct DNS_CACHE_ENTRY
    {
        public IntPtr pNext;
        public IntPtr pszName;
        public ushort wType;
        public ushort wDataLength;
        public uint dwFlags;
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsGetCacheDataTable", SetLastError = true)]
    private static extern int DnsGetCacheDataTable(out IntPtr pEntry);

    [DllImport("dnsapi.dll", EntryPoint = "DnsFree")]
    private static extern void DnsFree(IntPtr pData, int freeType);

    public class DnsQueryItem
    {
        public string Domain { get; set; } = string.Empty;
        public string RecordType { get; set; } = "A";
        public ushort RawType { get; set; }
        public string ThreatAssessment { get; set; } = "Safe"; // "Safe" | "Suspicious_TLD" | "Dynamic_DNS" | "High_Entropy_DGA"
        public string ThreatCategory { get; set; } = "Clean";
        public double EntropyScore { get; set; }
        public bool IsBlocked { get; set; }
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    }

    private static readonly HashSet<string> SuspiciousTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        ".top", ".xyz", ".onion", ".ru", ".su", ".buzz", ".fit", ".cc", ".tk", ".ml", ".ga",
        ".cf", ".gq", ".work", ".click", ".link", ".country", ".kim", ".stream", ".download"
    };

    private static readonly HashSet<string> DynamicDnsProviders = new(StringComparer.OrdinalIgnoreCase)
    {
        "duckdns.org", "ngrok.io", "no-ip.com", "hopto.org", "zapto.org", "bounceme.net",
        "servehttp.com", "dynu.net", "sytes.net", "ddns.net", "freedns.afraid.org"
    };

    private static readonly HashSet<string> KnownLegitimateDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com",
        "microsoft.com", "windows.com", "azure.com", "live.com", "office.com", "msn.com",
        "whatsapp.net", "whatsapp.com", "facebook.com", "fbcdn.net", "meta.com",
        "github.com", "cloudflare.com", "amazon.com", "amazonaws.com", "apple.com", "icloud.com",
        "wps.com", "wpscdn.com", "kingsoft.com", "discord.com", "discord.gg", "akamai.net",
        "fastly.net", "edgekey.net", "skype.com", "spotify.com", "netflix.com"
    };

    /// <summary>
    /// Reads the active Windows kernel DNS resolver cache via native dnsapi.dll,
    /// performs heuristic threat analysis on all resolved domains, and guarantees
    /// DnsFree cleanup of every DNS_CACHE_ENTRY node and pszName allocation.
    /// </summary>
    public static List<DnsQueryItem> GetActiveDnsCache()
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxNetworkApi.GetActiveDnsCache();
        }

        if (!OperatingSystem.IsWindows())
        {
            return new List<DnsQueryItem>();
        }

        IntPtr pHead = IntPtr.Zero;
        try
        {
            int status = DnsGetCacheDataTable(out pHead);
            if (status != 0 && pHead != IntPtr.Zero)
            {
                return EnumerateAndFreeDnsCache(
                    pHead,
                    readEntry: static ptr => Marshal.PtrToStructure<DNS_CACHE_ENTRY>(ptr),
                    readName: static ptr => ptr != IntPtr.Zero ? Marshal.PtrToStringUni(ptr) : null,
                    freeNative: static (ptr, freeType) => DnsFree(ptr, freeType));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[DnsTelemetry] Cache read notice: {ex.Message}");
        }

        return new List<DnsQueryItem>();
    }

    /// <summary>
    /// Traverses a native DNS_CACHE_ENTRY linked list and deterministically frees every
    /// pszName buffer and entry node via DnsFree(ptr, DnsFreeFlat) in a finally block,
    /// including on mid-traversal exceptions.
    /// </summary>
    public static List<DnsQueryItem> EnumerateAndFreeDnsCache(
        IntPtr pHead,
        Func<IntPtr, DNS_CACHE_ENTRY> readEntry,
        Func<IntPtr, string?> readName,
        Action<IntPtr, int> freeNative,
        Action<DnsQueryItem>? onItemAssessed = null)
    {
        var list = new List<DnsQueryItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        IntPtr current = pHead;
        try
        {
            while (current != IntPtr.Zero)
            {
                var entry = readEntry(current);
                IntPtr next = entry.pNext;
                IntPtr namePtr = entry.pszName;

                try
                {
                    string? rawName = readName(namePtr);
                    if (!string.IsNullOrWhiteSpace(rawName))
                    {
                        string domain = rawName.Trim().ToLowerInvariant();
                        if (seen.Add(domain))
                        {
                            var assessed = AssessDomain(domain, entry.wType);
                            onItemAssessed?.Invoke(assessed);
                            list.Add(assessed);
                        }
                    }
                }
                finally
                {
                    if (namePtr != IntPtr.Zero)
                    {
                        freeNative(namePtr, DnsFreeFlat);
                    }
                    freeNative(current, DnsFreeFlat);
                    current = next;
                }
            }
        }
        finally
        {
            // If an exception escaped before consuming the tail of the list, release all remaining nodes
            while (current != IntPtr.Zero)
            {
                IntPtr next = IntPtr.Zero;
                IntPtr namePtr = IntPtr.Zero;
                try
                {
                    var remaining = readEntry(current);
                    next = remaining.pNext;
                    namePtr = remaining.pszName;
                }
                catch
                {
                    // Stop walking if node memory cannot be dereferenced, still free current node below
                    next = IntPtr.Zero;
                }
                finally
                {
                    if (namePtr != IntPtr.Zero)
                    {
                        try { freeNative(namePtr, DnsFreeFlat); } catch { }
                    }
                    try { freeNative(current, DnsFreeFlat); } catch { }
                    current = next;
                }
            }
        }

        return list.OrderByDescending(d => d.ThreatAssessment != "Safe")
                   .ThenBy(d => d.Domain)
                   .ToList();
    }

    private static bool MatchesDomainOrSubdomain(string domain, string rootDomain)
    {
        return domain.Equals(rootDomain, StringComparison.OrdinalIgnoreCase) ||
               domain.EndsWith("." + rootDomain, StringComparison.OrdinalIgnoreCase);
    }

    public static DnsQueryItem AssessDomain(string domain, ushort rawType)
    {
        string typeStr = rawType switch
        {
            1 => "A (IPv4)",
            28 => "AAAA (IPv6)",
            5 => "CNAME",
            15 => "MX",
            16 => "TXT",
            12 => "PTR",
            2 => "NS",
            33 => "SRV",
            _ => $"Type-{rawType}"
        };

        string threat = "Safe";
        string category = "Clean";
        double entropy = CalculateEntropy(domain);

        // Check for Known Legitimate Infrastructure (strict domain or subdomain boundary)
        foreach (var kd in KnownLegitimateDomains)
        {
            if (MatchesDomainOrSubdomain(domain, kd))
            {
                return new DnsQueryItem
                {
                    Domain = domain,
                    RecordType = typeStr,
                    RawType = rawType,
                    ThreatAssessment = "Safe",
                    ThreatCategory = "Verified Infrastructure",
                    EntropyScore = Math.Round(entropy, 2),
                    IsBlocked = false,
                    Timestamp = DateTime.UtcNow
                };
            }
        }

        // Check for Dynamic DNS
        foreach (var ddns in DynamicDnsProviders)
        {
            if (MatchesDomainOrSubdomain(domain, ddns))
            {
                threat = "Dynamic_DNS";
                category = "Dynamic DNS Relay / Tunneling";
                break;
            }
        }

        // Check for Suspicious TLD
        if (threat == "Safe")
        {
            foreach (var tld in SuspiciousTlds)
            {
                if (domain.EndsWith(tld, StringComparison.OrdinalIgnoreCase))
                {
                    threat = "Suspicious_TLD";
                    category = $"High-Risk TLD ({tld})";
                    break;
                }
            }
        }

        // Check for High Entropy DGA (Domain Generation Algorithm)
        if (threat == "Safe" && entropy >= 3.65 && domain.Length > 12)
        {
            string hostPart = domain.Split('.')[0];
            if (hostPart.Length > 8 && !hostPart.Contains('-'))
            {
                threat = "High_Entropy_DGA";
                category = "Algorithmic DGA / C2 Beacon";
            }
        }

        return new DnsQueryItem
        {
            Domain = domain,
            RecordType = typeStr,
            RawType = rawType,
            ThreatAssessment = threat,
            ThreatCategory = category,
            EntropyScore = Math.Round(entropy, 2),
            IsBlocked = false,
            Timestamp = DateTime.UtcNow
        };
    }

    // Shannon Entropy Calculator for DGA Detection
    private static double CalculateEntropy(string s)
    {
        if (string.IsNullOrEmpty(s)) return 0;
        var map = new Dictionary<char, int>();
        foreach (char c in s)
        {
            map[c] = map.GetValueOrDefault(c, 0) + 1;
        }

        double len = s.Length;
        double entropy = 0.0;
        foreach (var kvp in map)
        {
            double p = kvp.Value / len;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
