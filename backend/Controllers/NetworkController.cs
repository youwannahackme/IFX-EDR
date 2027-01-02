using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Network;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class NetworkController : ControllerBase
{
    private readonly SysGuardDbContext _db;
    private readonly GeoIpService _geoIpService;

    public NetworkController(SysGuardDbContext db, GeoIpService geoIpService)
    {
        _db = db;
        _geoIpService = geoIpService;
    }

    [HttpGet]
    public async Task<IActionResult> GetActiveConnections()
    {
        var pidNameMap = new Dictionary<int, string>();
        var pidPathMap = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                pidNameMap[p.Id] = p.ProcessName;
                pidPathMap[p.Id] = Win32ProcessApi.GetProcessExecutablePath(p.Id);
            }
            catch { }
            finally
            {
                p.Dispose();
            }
        }

        var connections = Win32NetworkApi.GetAllActiveConnections(pidNameMap, pidPathMap);
        await _geoIpService.EnrichConnectionsAsync(connections);
        return Ok(connections);
    }

    [HttpGet("host-location")]
    public async Task<IActionResult> GetHostLocation()
    {
        var host = await _geoIpService.GetHostLocationAsync();
        return Ok(host);
    }

    public record CloseSocketRequest(string LocalEndpoint, string RemoteEndpoint);

    [HttpPost("close-socket")]
    public IActionResult CloseSocket([FromBody] CloseSocketRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.LocalEndpoint) || string.IsNullOrWhiteSpace(req.RemoteEndpoint))
        {
            return BadRequest(new { success = false, message = "Both LocalEndpoint and RemoteEndpoint are required." });
        }

        bool success = Win32NetworkApi.CloseTcpConnection(req.LocalEndpoint, req.RemoteEndpoint, out string error);
        if (success)
        {
            return Ok(new { success = true, message = $"TCP Connection {req.LocalEndpoint} -> {req.RemoteEndpoint} terminated cleanly." });
        }
        return BadRequest(new { success = false, message = error });
    }

    public record BlockTargetRequest(string TargetType, string TargetValue);

    [HttpPost("block")]
    public async Task<IActionResult> BlockTarget([FromBody] BlockTargetRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.TargetValue) || string.IsNullOrWhiteSpace(req.TargetType))
            return BadRequest(new { success = false, message = "Target type and target value are required." });

        bool success;
        string ruleName;
        string error;

        if (req.TargetType.Equals("Executable", StringComparison.OrdinalIgnoreCase))
        {
            success = Win32FirewallApi.BlockExecutable(req.TargetValue, out ruleName, out error);
        }
        else if (req.TargetType.Equals("IP", StringComparison.OrdinalIgnoreCase))
        {
            success = Win32FirewallApi.BlockRemoteIp(req.TargetValue, out ruleName, out error);
        }
        else
        {
            return BadRequest(new { success = false, message = $"Unsupported firewall target type '{req.TargetType}'. Allowed values: 'IP' or 'Executable'." });
        }

        if (!success)
        {
            return BadRequest(new { success = false, message = $"Firewall configuration error: {error}" });
        }

        var record = new FirewallRuleRecord
        {
            TargetType = req.TargetType,
            TargetValue = req.TargetValue,
            Direction = "Outbound",
            Action = "Block",
            RuleName = ruleName,
            CreatedAt = DateTime.UtcNow,
            IsActive = true
        };

        _db.FirewallRules.Add(record);
        await _db.SaveChangesAsync();

        string firewallLabel = OperatingSystem.IsLinux()
            ? "Linux Host Firewall (nftables/iptables)"
            : "Windows Advanced Firewall";
        return Ok(new { success = true, rule = record, message = $"Target '{req.TargetValue}' blocked via {firewallLabel}." });
    }

    [HttpGet("rules")]
    public async Task<IActionResult> GetFirewallRules()
    {
        var rules = await _db.FirewallRules.OrderByDescending(r => r.CreatedAt).ToListAsync();
        return Ok(rules);
    }

    [HttpDelete("rules/{id}")]
    public async Task<IActionResult> DeleteRule(string id)
    {
        var rule = await _db.FirewallRules.FindAsync(id);
        if (rule == null) return NotFound(new { success = false, message = "Rule not found" });

        Win32FirewallApi.RemoveRule(rule.RuleName, out string _);
        _db.FirewallRules.Remove(rule);
        await _db.SaveChangesAsync();

        return Ok(new { success = true, message = $"Firewall rule '{rule.RuleName}' deleted." });
    }

    [HttpGet("dns-cache")]
    public IActionResult GetDnsCache()
    {
        var cache = Win32DnsApi.GetActiveDnsCache();
        return Ok(cache);
    }
}

