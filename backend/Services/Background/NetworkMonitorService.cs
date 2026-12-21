using System.Diagnostics;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Network;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Background;

public class NetworkMonitorService : BackgroundService
{
    private readonly TelemetryWebSocketHub _wsHub;
    private readonly GeoIpService _geoIpService;

    public NetworkMonitorService(TelemetryWebSocketHub wsHub, GeoIpService geoIpService)
    {
        _wsHub = wsHub;
        _geoIpService = geoIpService;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Console.WriteLine("[NetworkMonitor] Active IP Helper socket poller started.");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // Build PID to Process Name and Path map
                var pidMap = new Dictionary<int, string>();
                var pidPathMap = new Dictionary<int, string>();
                foreach (var p in Process.GetProcesses())
                {
                    try
                    {
                        pidMap[p.Id] = p.ProcessName;
                        pidPathMap[p.Id] = Win32ProcessApi.GetProcessExecutablePath(p.Id);
                    }
                    catch { }
                    finally
                    {
                        p.Dispose();
                    }
                }

                var connections = Win32NetworkApi.GetAllActiveConnections(pidMap, pidPathMap);
                await _geoIpService.EnrichConnectionsAsync(connections);

                // Broadcast socket telemetry periodically
                await _wsHub.BroadcastAsync(new TelemetryMessage
                {
                    Type = "NETWORK_UPDATE",
                    Timestamp = DateTime.UtcNow,
                    Payload = new
                    {
                        totalConnections = connections.Count,
                        suspiciousCount = connections.Count(c => c.IsSuspicious),
                        sampleConnections = connections.Take(50).ToList()
                    }
                });
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[NetworkMonitor] Polling error: {ex.Message}");
            }

            await Task.Delay(2500, stoppingToken);
        }
    }
}

