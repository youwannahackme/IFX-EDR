using Microsoft.AspNetCore.Mvc;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class PersistenceController : ControllerBase
{
    private readonly SysGuardDbContext _db;
    private readonly TelemetryWebSocketHub _wsHub;

    public PersistenceController(SysGuardDbContext db, TelemetryWebSocketHub wsHub)
    {
        _db = db;
        _wsHub = wsHub;
    }

    [HttpGet]
    public IActionResult GetAll([FromQuery] bool includeSystem = false, [FromQuery] bool refresh = false)
    {
        var items = Win32PersistenceApi.GetAllPersistenceItems(includeSystem, refresh);
        var meta = Win32PersistenceApi.LastScanMetadata;
        Response.Headers["X-SysGuard-Scan-Utc"] = meta.ScannedAtUtc.ToString("O");
        Response.Headers["X-SysGuard-From-Cache"] = meta.FromCache.ToString().ToLowerInvariant();
        return Ok(items);
    }

    [HttpPost("delete")]
    public async Task<IActionResult> DeleteEntry([FromBody] Win32PersistenceApi.DeletePersistenceRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Category))
        {
            return BadRequest(new { success = false, message = "Persistence Category and Name are required" });
        }

        bool success = Win32PersistenceApi.DeletePersistenceEntry(req, out string error);
        if (!success)
        {
            bool isValidationRejection =
                error.StartsWith("Refused:", StringComparison.OrdinalIgnoreCase) ||
                error.StartsWith("Invalid ", StringComparison.OrdinalIgnoreCase) ||
                error.StartsWith("Unsupported ", StringComparison.OrdinalIgnoreCase) ||
                error.Contains("allowlist", StringComparison.OrdinalIgnoreCase) ||
                error.Contains("traversal", StringComparison.OrdinalIgnoreCase) ||
                error.Contains("safety-locked", StringComparison.OrdinalIgnoreCase);

            int statusCode = isValidationRejection ? StatusCodes.Status400BadRequest : StatusCodes.Status500InternalServerError;
            return StatusCode(statusCode, new { success = false, message = $"Failed to remove persistence entry: {error}" });
        }

        // Persist audit record in SQLite
        try
        {
            _db.SecurityEvents.Add(new SecurityEventRecord
            {
                EventType = "PERSISTENCE_REMOVED",
                Severity = "Info",
                SourceModule = "AutorunsManager",
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                {
                    req.Category,
                    req.Location,
                    req.Name,
                    req.TargetPath,
                    Action = "Deleted by Administrator operator"
                }),
                Timestamp = DateTime.UtcNow
            });
            await _db.SaveChangesAsync();

            // Broadcast real-time update (matching frontend PERSISTENCE_ALERT contract: type, name, location)
            await _wsHub.BroadcastAsync(new TelemetryMessage
            {
                Type = "PERSISTENCE_ALERT",
                Timestamp = DateTime.UtcNow,
                Payload = new { type = "PERSISTENCE_DELETED", action = "DELETED", category = req.Category, name = req.Name, location = req.Location }
            });
        }
        catch { }

        return Ok(new { success = true, message = $"Successfully removed persistence entry '{req.Name}'." });
    }

    public record VerifyFileRequest(string Path, bool BypassCache = true);

    [HttpPost("verify-file")]
    public IActionResult VerifyFileDetailed([FromBody] VerifyFileRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Path))
        {
            return BadRequest(new { success = false, message = "File or DLL path is required." });
        }

        var result = Win32SignatureApi.VerifyFileDetailed(req.Path, req.BypassCache);
        return Ok(result);
    }
}

