using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;

namespace SysGuard.Backend.Services.WebSockets;

public class TelemetryWebSocketHub
{
    private readonly ConcurrentDictionary<string, WebSocket> _sockets = new();
    private static readonly JsonSerializerOptions _jsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public async Task HandleWebSocketAsync(HttpContext context, WebSocket webSocket)
    {
        string socketId = Guid.NewGuid().ToString();
        _sockets.TryAdd(socketId, webSocket);
        Console.WriteLine($"[WebSocket] Client connected: {socketId} (Total: {_sockets.Count})");

        var buffer = new byte[1024 * 4];

        try
        {
            // Send welcome message
            var welcomeMsg = new TelemetryMessage
            {
                Type = "SYSTEM_STATUS",
                Timestamp = DateTime.UtcNow,
                Payload = new
                {
                    status = "CONNECTED",
                    node = Environment.MachineName,
                    agentVersion = "1.0.0-PROD"
                }
            };
            await SendDirectAsync(webSocket, welcomeMsg);

            while (webSocket.State == WebSocketState.Open)
            {
                var result = await webSocket.ReceiveAsync(new ArraySegment<byte>(buffer), CancellationToken.None);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    await webSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, "Closing", CancellationToken.None);
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WebSocket] Connection error ({socketId}): {ex.Message}");
        }
        finally
        {
            _sockets.TryRemove(socketId, out _);
            Console.WriteLine($"[WebSocket] Client disconnected: {socketId} (Total: {_sockets.Count})");
        }
    }

    public async Task BroadcastAsync(TelemetryMessage message)
    {
        if (_sockets.IsEmpty) return;

        string json = JsonSerializer.Serialize(message, _jsonOptions);
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        var buffer = new ArraySegment<byte>(bytes);

        var deadSockets = new List<string>();

        foreach (var (id, ws) in _sockets)
        {
            if (ws.State == WebSocketState.Open)
            {
                try
                {
                    await ws.SendAsync(buffer, WebSocketMessageType.Text, true, CancellationToken.None);
                }
                catch
                {
                    deadSockets.Add(id);
                }
            }
            else
            {
                deadSockets.Add(id);
            }
        }

        foreach (var deadId in deadSockets)
        {
            _sockets.TryRemove(deadId, out _);
        }
    }

    private static async Task SendDirectAsync(WebSocket ws, TelemetryMessage message)
    {
        if (ws.State != WebSocketState.Open) return;
        string json = JsonSerializer.Serialize(message, _jsonOptions);
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        await ws.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, true, CancellationToken.None);
    }
}

