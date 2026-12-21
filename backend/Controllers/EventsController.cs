using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;

namespace SysGuard.Backend.Controllers;

[ApiController]
[Route("api/[controller]")]
public class EventsController : ControllerBase
{
    private readonly SysGuardDbContext _db;

    public EventsController(SysGuardDbContext db)
    {
        _db = db;
    }

    public record PruneEventsRequest(int? RetentionDays = null);

    /// <summary>
    /// Paginated, filterable operational SecurityEvents query API.
    /// Kept strictly separate from Forensic Vault Incidents so operational telemetry can be
    /// inspected and pruned without ever altering tamper-evident forensic records or tombstones.
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> GetEvents(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50,
        [FromQuery] string? severity = null,
        [FromQuery] string? eventType = null,
        [FromQuery] string? sourceModule = null,
        [FromQuery] string? incidentId = null,
        [FromQuery] DateTime? fromUtc = null,
        [FromQuery] DateTime? toUtc = null)
    {
        int safePage = Math.Max(1, page);
        int safePageSize = Math.Clamp(pageSize, 1, 200);

        var query = _db.SecurityEvents.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(severity))
        {
            string sev = severity.Trim().ToLowerInvariant();
            query = query.Where(e => e.Severity.ToLower() == sev);
        }

        if (!string.IsNullOrWhiteSpace(eventType))
        {
            string et = eventType.Trim().ToLowerInvariant();
            query = query.Where(e => e.EventType.ToLower() == et);
        }

        if (!string.IsNullOrWhiteSpace(sourceModule))
        {
            string sm = sourceModule.Trim().ToLowerInvariant();
            query = query.Where(e => e.SourceModule.ToLower() == sm);
        }

        if (!string.IsNullOrWhiteSpace(incidentId))
        {
            string iid = incidentId.Trim();
            query = query.Where(e => e.IncidentId == iid);
        }

        if (fromUtc.HasValue)
        {
            var from = fromUtc.Value.Kind == DateTimeKind.Utc
                ? fromUtc.Value
                : DateTime.SpecifyKind(fromUtc.Value.ToUniversalTime(), DateTimeKind.Utc);
            query = query.Where(e => e.Timestamp >= from);
        }

        if (toUtc.HasValue)
        {
            var to = toUtc.Value.Kind == DateTimeKind.Utc
                ? toUtc.Value
                : DateTime.SpecifyKind(toUtc.Value.ToUniversalTime(), DateTimeKind.Utc);
            query = query.Where(e => e.Timestamp <= to);
        }

        int totalCount = await query.CountAsync();
        int totalPages = (int)Math.Ceiling(totalCount / (double)safePageSize);

        var items = await query
            .OrderByDescending(e => e.Timestamp)
            .ThenByDescending(e => e.Id)
            .Skip((safePage - 1) * safePageSize)
            .Take(safePageSize)
            .Select(e => new
            {
                id = e.Id,
                eventType = e.EventType,
                severity = e.Severity,
                sourceModule = e.SourceModule,
                detailsJson = e.DetailsJson,
                incidentId = e.IncidentId,
                timestamp = e.Timestamp
            })
            .ToListAsync();

        return Ok(new
        {
            totalCount,
            page = safePage,
            pageSize = safePageSize,
            totalPages,
            items
        });
    }

    /// <summary>
    /// Applies configurable retention pruning exclusively to operational SecurityEvents.
    /// NEVER modifies, deletes, or rewrites Forensic Vault Incidents or Tombstones.
    /// </summary>
    [HttpPost("prune")]
    public async Task<IActionResult> PruneEvents([FromBody] PruneEventsRequest? request = null)
    {
        int retentionDays;
        if (request?.RetentionDays.HasValue == true)
        {
            retentionDays = Math.Clamp(request.RetentionDays.Value, 1, 365);
        }
        else
        {
            var setting = await _db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == "SecurityEventRetentionDays");
            retentionDays = int.TryParse(setting?.Value, out int parsed) ? Math.Clamp(parsed, 1, 365) : 30;
        }

        int prunedCount = await PruneExpiredSecurityEventsAsync(_db, retentionDays);
        return Ok(new
        {
            success = true,
            retentionDays,
            prunedCount,
            vaultIncidentsUntouched = true,
            message = $"Pruned {prunedCount} expired operational SecurityEvents older than {retentionDays} day(s). Forensic Vault records and tombstones were not modified."
        });
    }

    public static async Task<int> PruneExpiredSecurityEventsAsync(SysGuardDbContext db, int retentionDays)
    {
        int clampedDays = Math.Clamp(retentionDays, 1, 365);
        DateTime cutoffUtc = DateTime.UtcNow.AddDays(-clampedDays);

        var expired = await db.SecurityEvents
            .Where(e => e.Timestamp < cutoffUtc)
            .ToListAsync();

        if (expired.Count == 0) return 0;

        db.SecurityEvents.RemoveRange(expired);
        await db.SaveChangesAsync();
        return expired.Count;
    }
}
