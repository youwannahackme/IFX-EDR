using Microsoft.AspNetCore.Mvc;
using SysGuard.Backend.Data;
using SysGuard.Backend.Services.Ai;

namespace SysGuard.Backend.Controllers;

/// <summary>
/// Read-only local AI Security Analyst API.
/// Protected by unified X-SysGuard-Token middleware on /api/*.
/// Strictly advisory: never terminates processes, modifies firewall rules,
/// deletes persistence entries, runs shell commands, or changes operational modes.
/// </summary>
[ApiController]
[Route("api/ai")]
public class AiAnalystController : ControllerBase
{
    private readonly SysGuardDbContext _db;
    private readonly AiSecurityAnalystService _analyst;

    public AiAnalystController(SysGuardDbContext db, AiSecurityAnalystService analyst)
    {
        _db = db;
        _analyst = analyst;
    }

    [HttpGet("status")]
    public async Task<IActionResult> GetStatus(CancellationToken cancellationToken)
    {
        var status = await _analyst.GetStatusAsync(_db, cancellationToken);
        return Ok(status);
    }

    [HttpGet("targets")]
    public async Task<IActionResult> GetTargets(CancellationToken cancellationToken)
    {
        var targets = await _analyst.GetInvestigationTargetsAsync(_db, cancellationToken);
        return Ok(targets);
    }

    [HttpPost("analyze")]
    public async Task<IActionResult> Analyze([FromBody] AiAnalyzeRequest? request, CancellationToken cancellationToken)
    {
        var result = await _analyst.AnalyzeAsync(_db, request ?? new AiAnalyzeRequest(), cancellationToken: cancellationToken);
        if (result.StatusCode == "TARGET_NOT_FOUND")
        {
            return NotFound(result);
        }
        if (result.StatusCode == "TOMBSTONE_NOT_ANALYZABLE")
        {
            return BadRequest(result);
        }
        return Ok(result);
    }

    [HttpPost("report")]
    public async Task<IActionResult> GenerateReport([FromBody] AiReportRequest? request, CancellationToken cancellationToken)
    {
        var result = await _analyst.GenerateReportAsync(_db, request ?? new AiReportRequest(), cancellationToken: cancellationToken);
        if (result.StatusCode == "TARGET_NOT_FOUND")
        {
            return NotFound(result);
        }
        if (result.StatusCode == "TOMBSTONE_NOT_ANALYZABLE")
        {
            return BadRequest(result);
        }
        return Ok(result);
    }

    [HttpPost("chat")]
    public async Task<IActionResult> Chat([FromBody] AiChatRequest? request, CancellationToken cancellationToken)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Question))
        {
            return BadRequest(new { success = false, statusCode = "EMPTY_QUESTION", message = "Question is required." });
        }

        var result = await _analyst.InvestigateChatAsync(_db, request, cancellationToken: cancellationToken);
        return Ok(result);
    }
}
