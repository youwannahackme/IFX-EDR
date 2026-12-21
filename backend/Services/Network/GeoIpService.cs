using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json.Serialization;
using SysGuard.Backend.Services.Native;

namespace SysGuard.Backend.Services.Network;

public class GeoIpResult
{
    [JsonPropertyName("query")]
    public string Query { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("country")]
    public string Country { get; set; } = string.Empty;

    [JsonPropertyName("countryCode")]
    public string CountryCode { get; set; } = string.Empty;

    [JsonPropertyName("regionName")]
    public string RegionName { get; set; } = string.Empty;

    [JsonPropertyName("city")]
    public string City { get; set; } = string.Empty;

    [JsonPropertyName("lat")]
    public double Lat { get; set; }

    [JsonPropertyName("lon")]
    public double Lon { get; set; }

    [JsonPropertyName("isp")]
    public string Isp { get; set; } = string.Empty;

    [JsonPropertyName("org")]
    public string Org { get; set; } = string.Empty;

    [JsonPropertyName("timezone")]
    public string Timezone { get; set; } = string.Empty;
}

public class HostLocationInfo
{
    public string Ip { get; set; } = "127.0.0.1";
    public string Country { get; set; } = "Local Endpoint";
    public string CountryCode { get; set; } = "LOC";
    public string City { get; set; } = "Local Host";
    public double Latitude { get; set; } = 0.0;
    public double Longitude { get; set; } = 0.0;
    public string Isp { get; set; } = "Local Host";
    public string Timezone { get; set; } = "UTC";
}

public class GeoIpService
{
    private sealed record CachedGeoEntry(GeoIpResult Data, DateTime ExpiresAtUtc);

    private readonly HttpClient _http;
    private readonly ConcurrentDictionary<string, CachedGeoEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxCacheEntries = 2048;
    private static readonly TimeSpan CacheEntryTtl = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan NegativeCacheEntryTtl = TimeSpan.FromMinutes(5);
    private HostLocationInfo? _cachedHostLocation;
    private readonly SemaphoreSlim _batchLock = new(1, 1);
    private bool _isOffline = false;
    private DateTime _offlineRetryAfter = DateTime.MinValue;

    // External GeoIP lookups are always enabled by default for live Global Threat Map geolocation.
    private volatile bool _externalLookupEnabled = true;

    public bool ExternalLookupEnabled => _externalLookupEnabled;

    public void SetExternalLookupEnabled(bool enabled)
    {
        _externalLookupEnabled = enabled;
        if (!enabled)
        {
            _cachedHostLocation = null;
        }
        else
        {
            _isOffline = false;
            _offlineRetryAfter = DateTime.MinValue;
        }
    }

    public GeoIpService(HttpClient http)
    {
        _http = http;
        _http.Timeout = TimeSpan.FromSeconds(5);

        // Pre-seed strictly offline local entries for well-known public DNS resolvers (zero network calls)
        var staticExpiry = DateTime.MaxValue;
        _cache["8.8.8.8"] = new CachedGeoEntry(new GeoIpResult { Query = "8.8.8.8", Status = "success", Country = "United States", CountryCode = "US", City = "Mountain View", Lat = 37.42, Lon = -122.08, Isp = "Google LLC" }, staticExpiry);
        _cache["8.8.4.4"] = new CachedGeoEntry(new GeoIpResult { Query = "8.8.4.4", Status = "success", Country = "United States", CountryCode = "US", City = "Mountain View", Lat = 37.42, Lon = -122.08, Isp = "Google LLC" }, staticExpiry);
        _cache["1.1.1.1"] = new CachedGeoEntry(new GeoIpResult { Query = "1.1.1.1", Status = "success", Country = "Australia", CountryCode = "AU", City = "Sydney", Lat = -33.87, Lon = 151.21, Isp = "Cloudflare" }, staticExpiry);
        _cache["1.0.0.1"] = new CachedGeoEntry(new GeoIpResult { Query = "1.0.0.1", Status = "success", Country = "Australia", CountryCode = "AU", City = "Sydney", Lat = -33.87, Lon = 151.21, Isp = "Cloudflare" }, staticExpiry);
        _cache["9.9.9.9"] = new CachedGeoEntry(new GeoIpResult { Query = "9.9.9.9", Status = "success", Country = "United States", CountryCode = "US", City = "Berkeley", Lat = 37.87, Lon = -122.27, Isp = "Quad9" }, staticExpiry);
    }

    private bool TryGetValidCached(string ip, out GeoIpResult? result)
    {
        if (_cache.TryGetValue(ip, out var entry))
        {
            if (entry.ExpiresAtUtc >= DateTime.UtcNow)
            {
                result = entry.Data;
                return true;
            }
            _cache.TryRemove(ip, out _);
        }
        result = null;
        return false;
    }

    private void PutCacheEntry(string ip, GeoIpResult geo, TimeSpan? ttl = null)
    {
        if (_cache.Count > MaxCacheEntries)
        {
            DateTime now = DateTime.UtcNow;
            foreach (var expired in _cache.Where(kv => kv.Value.ExpiresAtUtc < now).Select(kv => kv.Key).ToList())
            {
                _cache.TryRemove(expired, out _);
            }
            if (_cache.Count > MaxCacheEntries)
            {
                foreach (var oldest in _cache.Where(kv => kv.Value.ExpiresAtUtc != DateTime.MaxValue).OrderBy(kv => kv.Value.ExpiresAtUtc).Take(_cache.Count / 2))
                {
                    _cache.TryRemove(oldest.Key, out _);
                }
            }
        }
        _cache[ip] = new CachedGeoEntry(geo, DateTime.UtcNow.Add(ttl ?? CacheEntryTtl));
    }

    public async Task<HostLocationInfo> GetHostLocationAsync()
    {
        if (!_externalLookupEnabled)
        {
            return new HostLocationInfo();
        }

        if (_cachedHostLocation != null) return _cachedHostLocation;

        try
        {
            var res = await _http.GetFromJsonAsync<GeoIpResult>("http://ip-api.com/json/");
            if (res != null && res.Status == "success" && (res.Lat != 0 || res.Lon != 0))
            {
                _cachedHostLocation = new HostLocationInfo
                {
                    Ip = res.Query,
                    Country = res.Country,
                    CountryCode = res.CountryCode,
                    City = res.City,
                    Latitude = res.Lat,
                    Longitude = res.Lon,
                    Isp = string.IsNullOrWhiteSpace(res.Isp) ? res.Org : res.Isp,
                    Timezone = string.IsNullOrWhiteSpace(res.Timezone) ? "UTC" : res.Timezone
                };
                return _cachedHostLocation;
            }
        }
        catch { }

        return new HostLocationInfo { City = "External GeoIP Unavailable" };
    }

    public static bool IsPrivateOrLocalIp(string ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || ip == "*:*" || ip == "0.0.0.0" || ip == "::1" || ip == "::") return true;

        if (IPAddress.TryParse(ip, out var parsed))
        {
            if (IPAddress.IsLoopback(parsed) || parsed.Equals(IPAddress.Any) || parsed.Equals(IPAddress.IPv6Any) || parsed.Equals(IPAddress.Broadcast))
                return true;

            if (parsed.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = parsed.GetAddressBytes();
                if (b[0] == 10 || b[0] == 127 || b[0] == 0) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 169 && b[1] == 254) return true;
                if (b[0] == 172 && b[1] is >= 16 and <= 31) return true;
                // CGNAT 100.64.0.0/10 (Tailscale, corporate VPNs, ISP CGNAT)
                if (b[0] == 100 && b[1] is >= 64 and <= 127) return true;
                // Multicast & Reserved (224.0.0.0/4 - 255.255.255.255)
                if (b[0] >= 224) return true;
                return false;
            }

            if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (parsed.IsIPv6LinkLocal || parsed.IsIPv6Multicast || parsed.IsIPv6SiteLocal) return true;
                byte[] b = parsed.GetAddressBytes();
                // IPv6 ULA fc00::/7
                if ((b[0] & 0xFE) == 0xFC) return true;
                return false;
            }
        }

        return true; // Fail closed: never send malformed/unparseable endpoints externally
    }

    public async Task EnrichConnectionsAsync(List<Win32NetworkApi.SocketConnection> connections)
    {
        var unCachedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var conn in connections)
        {
            string remoteIp = ExtractIp(conn.RemoteEndpoint);
            conn.RemoteIp = remoteIp;

            if (IsPrivateOrLocalIp(remoteIp))
            {
                conn.IsLocal = true;
                conn.City = "Local LAN / Loopback";
                conn.Country = "Local Network";
                conn.CountryCode = "LAN";
                conn.Isp = "Private Intranet";
                continue;
            }

            conn.IsLocal = false;

            if (TryGetValidCached(remoteIp, out var cached) && cached != null)
            {
                conn.City = cached.City;
                conn.Country = cached.Country;
                conn.CountryCode = cached.CountryCode;
                conn.Latitude = cached.Lat;
                conn.Longitude = cached.Lon;
                conn.Isp = string.IsNullOrWhiteSpace(cached.Isp) ? cached.Org : cached.Isp;
            }
            else
            {
                unCachedIps.Add(remoteIp);
            }
        }

        if (unCachedIps.Count == 0) return;

        // Strictly block all external HTTP telemetry unless operator explicitly opted in
        if (!_externalLookupEnabled)
        {
            ApplyNonPersistentLocalFallback(connections, unCachedIps, "External GeoIP Disabled (Local-Only)");
            return;
        }

        // Offline circuit breaker check: if internet timed out recently, fall back without polluting cache permanently
        if (_isOffline && DateTime.UtcNow < _offlineRetryAfter)
        {
            ApplyNonPersistentLocalFallback(connections, unCachedIps, "External Host (Offline Mode)");
            return;
        }

        // Perform batch query for up to 50 un-cached external IPs
        try
        {
            if (await _batchLock.WaitAsync(100))
            {
                try
                {
                    var ipsToQuery = unCachedIps.Take(50).ToList();
                    var response = await _http.PostAsJsonAsync("http://ip-api.com/batch", ipsToQuery);
                    if (response.IsSuccessStatusCode)
                    {
                        _isOffline = false;
                        var results = await response.Content.ReadFromJsonAsync<List<GeoIpResult>>();
                        if (results != null)
                        {
                            foreach (var geo in results)
                            {
                                if (string.IsNullOrEmpty(geo.Query)) continue;

                                if (geo.Status == "success")
                                {
                                    PutCacheEntry(geo.Query, geo);
                                }
                                else
                                {
                                    PutCacheEntry(geo.Query, new GeoIpResult
                                    {
                                        Query = geo.Query,
                                        Status = "fail",
                                        Country = "External Remote",
                                        CountryCode = "EXT",
                                        City = "Unresolved Remote Host",
                                        Lat = 0.0,
                                        Lon = 0.0,
                                        Isp = "Unmapped Remote Host"
                                    }, NegativeCacheEntryTtl);
                                }
                            }

                            foreach (var conn in connections)
                            {
                                if (!conn.IsLocal && !string.IsNullOrEmpty(conn.RemoteIp) && TryGetValidCached(conn.RemoteIp, out var cached) && cached != null)
                                {
                                    conn.City = cached.City;
                                    conn.Country = cached.Country;
                                    conn.CountryCode = cached.CountryCode;
                                    conn.Latitude = cached.Lat;
                                    conn.Longitude = cached.Lon;
                                    conn.Isp = string.IsNullOrWhiteSpace(cached.Isp) ? cached.Org : cached.Isp;
                                }
                            }
                        }
                    }
                    else
                    {
                        TripOfflineMode();
                        ApplyNonPersistentLocalFallback(connections, unCachedIps, "External Host (Offline Mode)");
                    }
                }
                finally
                {
                    _batchLock.Release();
                }
            }
        }
        catch
        {
            TripOfflineMode();
            ApplyNonPersistentLocalFallback(connections, unCachedIps, "External Host (Offline Mode)");
        }
    }

    private void TripOfflineMode()
    {
        _isOffline = true;
        _offlineRetryAfter = DateTime.UtcNow.AddSeconds(60);
    }

    private static void ApplyNonPersistentLocalFallback(
        List<Win32NetworkApi.SocketConnection> connections,
        HashSet<string> ips,
        string ispLabel)
    {
        foreach (var conn in connections)
        {
            if (!conn.IsLocal && !string.IsNullOrEmpty(conn.RemoteIp) && ips.Contains(conn.RemoteIp))
            {
                conn.Country = "External Remote";
                conn.CountryCode = "EXT";
                conn.City = "Unresolved Remote Host";
                conn.Latitude = 0.0;
                conn.Longitude = 0.0;
                conn.Isp = ispLabel;
            }
        }
    }

    private static string ExtractIp(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return string.Empty;
        if (endpoint.StartsWith('['))
        {
            int endBracket = endpoint.IndexOf(']');
            if (endBracket > 1) return endpoint[1..endBracket];
        }
        int colonIdx = endpoint.LastIndexOf(':');
        return colonIdx > 0 ? endpoint[..colonIdx] : endpoint;
    }
}
