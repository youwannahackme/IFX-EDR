using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Xunit;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Ai;
using SysGuard.Backend.Services.Background;
using SysGuard.Backend.Services.Forensics;
using SysGuard.Backend.Services.Network;
using SysGuard.Backend.Services.Security;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Tests;

[Trait("Category", "Integration")]
public class BackendIntegrationTests
{
    private sealed class NoOpHttpHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"status\":\"fail\"}")
            });
        }
    }

    private static (string TempDir, string DbPath, string AnchorPath, byte[] HmacKey, byte[] MediaKey) CreateIsolatedEnv()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"sysguard_int_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "integration.db");
        string anchorPath = Path.Combine(tempDir, "chain_anchor.manifest");

        byte[] hmacKey = new byte[32];
        byte[] mediaKey = new byte[32];
        RandomNumberGenerator.Fill(hmacKey);
        RandomNumberGenerator.Fill(mediaKey);

        using var db = OpenDb(dbPath);
        db.Database.EnsureCreated();
        db.Database.ExecuteSqlRaw("PRAGMA journal_mode = WAL;");
        return (tempDir, dbPath, anchorPath, hmacKey, mediaKey);
    }

    private static SysGuardDbContext OpenDb(string dbPath)
    {
        var options = new DbContextOptionsBuilder<SysGuardDbContext>()
            .UseSqlite($"Data Source={dbPath}")
            .Options;
        return new SysGuardDbContext(options);
    }

    private static void CleanupEnv(string tempDir)
    {
        try
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
        catch { }
    }

    // =========================================================================
    // 1. AUTHENTICATION & AUTHORIZATION ACROSS SENSITIVE API ROUTES + WS TICKETS
    // =========================================================================

    [Fact]
    public void AuthMiddleware_EnforcesTokenAcrossAllSensitiveRoutes_AndSingleUseWsTickets()
    {
        LocalApiSecurityManager.InitializeToken();
        string validToken = LocalApiSecurityManager.CurrentSessionToken;

        string[] protectedPaths =
        {
            "/api/events",
            "/api/events/prune",
            "/api/vault",
            "/api/vault/verify-chain",
            "/api/settings",
            "/api/personaldefense/status",
            "/api/personaldefense/simulate-canary",
            "/api/processes",
            "/api/persistence",
            "/api/network"
        };

        foreach (string path in protectedPaths)
        {
            // Missing token MUST be rejected with 401
            var deniedMissing = LocalApiSecurityManager.AuthorizeApiRequest(path, "GET", null);
            Assert.False(deniedMissing.Allowed);
            Assert.Equal(401, deniedMissing.StatusCode);

            // Wrong token MUST be rejected with 401
            var deniedWrong = LocalApiSecurityManager.AuthorizeApiRequest(path, "POST", "invalid_token_xyz");
            Assert.False(deniedWrong.Allowed);
            Assert.Equal(401, deniedWrong.StatusCode);

            // Valid session token MUST be accepted
            var allowed = LocalApiSecurityManager.AuthorizeApiRequest(path, "GET", validToken);
            Assert.True(allowed.Allowed);
        }

        // Single-use WebSocket ticket MUST succeed once and fail on replay
        string ticket = LocalApiSecurityManager.IssueWebSocketTicket();
        Assert.False(string.IsNullOrWhiteSpace(ticket));
        Assert.True(LocalApiSecurityManager.TryConsumeWebSocketTicket(ticket));
        Assert.False(LocalApiSecurityManager.TryConsumeWebSocketTicket(ticket));
    }

    // =========================================================================
    // 2. EVENTS CONTROLLER: PAGINATION, FILTERING, CORRELATION & SAFE PRUNING
    // =========================================================================

    [Fact]
    public async Task EventsController_PaginatesFiltersAndCorrelatesByIncidentId()
    {
        var (tempDir, dbPath, _, _, _) = CreateIsolatedEnv();
        try
        {
            await using var db = OpenDb(dbPath);
            DateTime now = DateTime.UtcNow;

            db.SecurityEvents.AddRange(
                new SecurityEventRecord
                {
                    Id = "EVT_1",
                    EventType = "RANSOMWARE_CANARY_SIMULATION",
                    Severity = "Critical",
                    SourceModule = "RansomwareCanaryService",
                    IncidentId = "INC_CORR_1",
                    DetailsJson = "{\"synthetic\":true}",
                    Timestamp = now.AddMinutes(-30)
                },
                new SecurityEventRecord
                {
                    Id = "EVT_2",
                    EventType = "BADUSB_ALERT",
                    Severity = "Warning",
                    SourceModule = "PeripheralSecurityService",
                    IncidentId = null,
                    DetailsJson = "{\"synthetic\":true}",
                    Timestamp = now.AddMinutes(-10)
                },
                new SecurityEventRecord
                {
                    Id = "EVT_3",
                    EventType = "ADMIN_ALERT",
                    Severity = "Critical",
                    SourceModule = "SettingsController.TestAlert",
                    IncidentId = "INC_CORR_1",
                    DetailsJson = "{\"synthetic\":true}",
                    Timestamp = now.AddMinutes(-5)
                });
            await db.SaveChangesAsync();

            var controller = new EventsController(db);

            // Filter by IncidentId
            var byIncResult = Assert.IsType<OkObjectResult>(await controller.GetEvents(incidentId: "INC_CORR_1"));
            using var byIncJson = JsonDocument.Parse(JsonSerializer.Serialize(byIncResult.Value));
            Assert.Equal(2, byIncJson.RootElement.GetProperty("totalCount").GetInt32());

            // Filter by Severity + Pagination (pageSize=1, page=1)
            var pagedResult = Assert.IsType<OkObjectResult>(await controller.GetEvents(page: 1, pageSize: 1, severity: "Critical"));
            using var pagedJson = JsonDocument.Parse(JsonSerializer.Serialize(pagedResult.Value));
            Assert.Equal(2, pagedJson.RootElement.GetProperty("totalCount").GetInt32());
            Assert.Equal(2, pagedJson.RootElement.GetProperty("totalPages").GetInt32());
            Assert.Equal(1, pagedJson.RootElement.GetProperty("items").GetArrayLength());
            Assert.Equal("EVT_3", pagedJson.RootElement.GetProperty("items")[0].GetProperty("id").GetString());
        }
        finally
        {
            CleanupEnv(tempDir);
        }
    }

    [Fact]
    public async Task EventsController_PruneExpiredSecurityEvents_NeverModifiesForensicVaultIncidents()
    {
        var (tempDir, dbPath, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            await using var db = OpenDb(dbPath);

            // Seed 1 expired operational event + 1 fresh operational event
            db.SecurityEvents.AddRange(
                new SecurityEventRecord
                {
                    Id = "EVT_EXPIRED",
                    EventType = "PROCESS_START",
                    Severity = "Info",
                    SourceModule = "ProcessMonitorService",
                    Timestamp = DateTime.UtcNow.AddDays(-60)
                },
                new SecurityEventRecord
                {
                    Id = "EVT_FRESH",
                    EventType = "PROCESS_START",
                    Severity = "Info",
                    SourceModule = "ProcessMonitorService",
                    Timestamp = DateTime.UtcNow.AddHours(-2)
                });
            await db.SaveChangesAsync();

            // Seed an OLD Forensic Vault Incident (older than 30 days) into the same DB
            var vaultIncident = new IncidentRecord
            {
                Id = "VAULT_OLD_001",
                ProcessName = "synthetic_admin.exe",
                Pid = 4242,
                ExecutablePath = @"C:\Synthetic\admin.exe",
                CommandLine = "synthetic_admin.exe --verify",
                Sha256Hash = new string('a', 64),
                Timestamp = DateTime.UtcNow.AddDays(-60)
            };
            await VaultController.SignAndAnchorIncidentAsync(
                db, vaultIncident, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);

            // Prune operational SecurityEvents older than 30 days
            var controller = new EventsController(db);
            var pruneResult = Assert.IsType<OkObjectResult>(
                await controller.PruneEvents(new EventsController.PruneEventsRequest(RetentionDays: 30)));
            using var pruneJson = JsonDocument.Parse(JsonSerializer.Serialize(pruneResult.Value));

            Assert.Equal(1, pruneJson.RootElement.GetProperty("prunedCount").GetInt32());
            Assert.True(pruneJson.RootElement.GetProperty("vaultIncidentsUntouched").GetBoolean());

            // Verify expired SecurityEvent was pruned, fresh SecurityEvent kept
            Assert.Equal(1, await db.SecurityEvents.CountAsync());
            Assert.NotNull(await db.SecurityEvents.FindAsync("EVT_FRESH"));

            // Verify Forensic Vault Incident and chain integrity are 100% untouched
            Assert.Equal(1, await db.Incidents.CountAsync());
            var chainVerify = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, hmacKey);
            Assert.True(chainVerify.ChainIntact);
            Assert.Equal("VERIFIED_CHAIN_INTEGRITY", chainVerify.Status);
        }
        finally
        {
            CleanupEnv(tempDir);
        }
    }

    // =========================================================================
    // 3. SETTINGS CONTROLLER: PRIVACY DEFAULTS + OPT-IN CLIPBOARD/GEOIP WIRING
    // =========================================================================

    [Fact]
    public async Task SettingsController_DefaultsAllSensitiveSensorsOff_AndWiresOptInChanges()
    {
        var (tempDir, dbPath, _, _, _) = CreateIsolatedEnv();
        bool originalClipboardSetting = PeripheralSecurityService.ClipboardMonitoringEnabled;
        try
        {
            await using var db = OpenDb(dbPath);
            var wsHub = new TelemetryWebSocketHub();
            var geoIp = new GeoIpService(new HttpClient(new NoOpHttpHandler()));
            var vaultStorage = new VaultStorageManager();
            var screen = new ScreenCaptureService();
            var webcam = new WebcamCaptureService();
            var audio = new AudioRecordingService(null!, wsHub);
            var discord = new DiscordAlertDispatcher(new HttpClient(new NoOpHttpHandler()));

            var controller = new SettingsController(db, vaultStorage, screen, webcam, audio, discord, geoIp, wsHub);

            // Default settings MUST be strictly opt-in (false)
            var getRes = Assert.IsType<OkObjectResult>(await controller.GetSettings());
            using var defaultJson = JsonDocument.Parse(JsonSerializer.Serialize(getRes.Value));
            Assert.False(defaultJson.RootElement.GetProperty("enableScreenCapture").GetBoolean());
            Assert.False(defaultJson.RootElement.GetProperty("enableWebcamCapture").GetBoolean());
            Assert.False(defaultJson.RootElement.GetProperty("enableAudioCapture").GetBoolean());
            Assert.False(defaultJson.RootElement.GetProperty("enableDiscordAlerts").GetBoolean());
            Assert.True(defaultJson.RootElement.GetProperty("enableExternalGeoIp").GetBoolean());
            Assert.False(defaultJson.RootElement.GetProperty("enableClipboardMonitoring").GetBoolean());
            Assert.Equal(30, defaultJson.RootElement.GetProperty("securityEventRetentionDays").GetInt32());

            // Save opt-in toggles and confirm live runtime flags update immediately
            var saveRes = Assert.IsType<OkObjectResult>(await controller.SaveSettings(new SettingsController.SaveSettingsRequest(
                DiscordWebhookUrl: null,
                AudioDurationSeconds: 15,
                OperationalMode: "DETECT_AND_ALERT",
                EnableAudioCapture: false,
                EnableWebcamCapture: false,
                EnableScreenCapture: false,
                EnableDiscordAlerts: false,
                EnableExternalGeoIp: true,
                EvidenceRetentionDays: 14,
                EnableClipboardMonitoring: true,
                SecurityEventRetentionDays: 7)));

            Assert.True(PeripheralSecurityService.ClipboardMonitoringEnabled);
            Assert.True(geoIp.ExternalLookupEnabled);

            var afterRes = Assert.IsType<OkObjectResult>(await controller.GetSettings());
            using var afterJson = JsonDocument.Parse(JsonSerializer.Serialize(afterRes.Value));
            Assert.True(afterJson.RootElement.GetProperty("enableClipboardMonitoring").GetBoolean());
            Assert.True(afterJson.RootElement.GetProperty("enableExternalGeoIp").GetBoolean());
            Assert.Equal(7, afterJson.RootElement.GetProperty("securityEventRetentionDays").GetInt32());
        }
        finally
        {
            PeripheralSecurityService.ClipboardMonitoringEnabled = originalClipboardSetting;
            CleanupEnv(tempDir);
        }
    }

    // =========================================================================
    // 4. PERSONAL DEFENSE CONTROLLER: CANARY SIMULATION & TRUTHFUL STATUS
    // =========================================================================

    [Fact]
    public async Task PersonalDefenseController_SimulateCanaryAndStatus_ReturnsTruthfulMetadataAndPersistsEvent()
    {
        var (tempDir, dbPath, _, _, _) = CreateIsolatedEnv();
        try
        {
            await using var db = OpenDb(dbPath);
            var wsHub = new TelemetryWebSocketHub();
            var controller = new PersonalDefenseController(db, wsHub);

            var statusRes = Assert.IsType<OkObjectResult>(controller.GetStatus());
            using var statusJson = JsonDocument.Parse(JsonSerializer.Serialize(statusRes.Value));
            var pSec = statusJson.RootElement.GetProperty("peripheralSecurity");
            var stealer = statusJson.RootElement.GetProperty("stealerAndRansomware");

            Assert.Equal("NOT_IMPLEMENTED_VID_PID_ENUMERATION_ONLY", pSec.GetProperty("badUsbLiveTimingStatus").GetString());
            Assert.False(string.IsNullOrWhiteSpace(stealer.GetProperty("stealerLimitation").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(stealer.GetProperty("operationalMode").GetString()));

            var simRes = Assert.IsType<OkObjectResult>(await controller.SimulateCanaryTampering());
            using var simJson = JsonDocument.Parse(JsonSerializer.Serialize(simRes.Value));
            Assert.True(simJson.RootElement.GetProperty("success").GetBoolean());
            Assert.True(simJson.RootElement.GetProperty("simulated").GetBoolean());

            var logged = await db.SecurityEvents.FirstOrDefaultAsync(e => e.EventType == "RANSOMWARE_CANARY_SIMULATION");
            Assert.NotNull(logged);
        }
        finally
        {
            CleanupEnv(tempDir);
        }
    }

    // =========================================================================
    // 5. FORENSIC VAULT END-TO-END: ENCRYPT -> VERIFY -> TOMBSTONE -> VERIFY
    // =========================================================================

    [Fact]
    public async Task ForensicVault_EncryptedRecord_VerifyAndAuditableTombstonePreservesChain()
    {
        var (tempDir, dbPath, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            await using var db = OpenDb(dbPath);

            var inc1 = new IncidentRecord
            {
                Id = "INT_INC_1",
                ProcessName = "synthetic_tool_1.exe",
                Pid = 1111,
                ExecutablePath = @"C:\Synthetic\tool1.exe",
                CommandLine = "tool1.exe --secret=none",
                Sha256Hash = new string('1', 64),
                Timestamp = DateTime.UtcNow.AddMinutes(-2)
            };
            var inc2 = new IncidentRecord
            {
                Id = "INT_INC_2",
                ProcessName = "synthetic_tool_2.exe",
                Pid = 2222,
                ExecutablePath = @"C:\Synthetic\tool2.exe",
                CommandLine = "tool2.exe --check",
                Sha256Hash = new string('2', 64),
                Timestamp = DateTime.UtcNow.AddMinutes(-1)
            };

            await VaultController.SignAndAnchorIncidentAsync(db, inc1, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);
            await VaultController.SignAndAnchorIncidentAsync(db, inc2, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);

            // Verify raw DB stores encrypted payload rather than plaintext CommandLine
            var rawInc1 = await db.Incidents.AsNoTracking().FirstAsync(i => i.Id == "INT_INC_1");
            Assert.Equal("[ENCRYPTED_IN_VAULT]", rawInc1.CommandLine);
            Assert.False(string.IsNullOrWhiteSpace(rawInc1.EncryptedMetadataPayload));

            // Purge inc1 via auditable tombstone (no history rewrite)
            var (ok, tombstone, _) = await VaultController.TombstoneIncidentAsync(
                db, "INT_INC_1", "INTEGRATION_TEST_PURGE", anchorPath, hmacKey, overrideVaultRoot: tempDir);
            Assert.True(ok);
            Assert.NotNull(tombstone);
            Assert.Equal("TOMBSTONE", tombstone!.RecordType);
            Assert.Equal("INT_INC_1", tombstone.TombstoneTargetId);

            // Verify chain remains intact with 2 original records + 1 tombstone = 3 total chained records
            var verify = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, hmacKey);
            Assert.True(verify.ChainIntact);
            Assert.Equal("VERIFIED_CHAIN_INTEGRITY", verify.Status);
            Assert.Equal(3, verify.TotalIncidents);
            Assert.Equal(1, await db.Incidents.CountAsync(i => i.RecordType == "INCIDENT" && !i.IsPurged));
            Assert.Equal(1, await db.Incidents.CountAsync(i => i.RecordType == "TOMBSTONE"));
        }
        finally
        {
            CleanupEnv(tempDir);
        }
    }

    // =========================================================================
    // 6. AI ANALYST CONTROLLER END-TO-END INTEGRATION (REAL CONTROLLER + DB)
    // =========================================================================

    private sealed class IntegrationMockAiProvider : IAiInferenceProvider
    {
        public string ProviderName => "IntegrationStubOllama";

        public Task<AiProviderHealth> CheckHealthAsync(string endpointUrl, string configuredModel, int timeoutSeconds, CancellationToken ct = default)
            => Task.FromResult(new AiProviderHealth(true, ProviderName, endpointUrl, configuredModel, true, new List<string> { configuredModel }, null, "Stub ready.", EndpointReachable: true, InferenceHealthCheckPassed: true));

        public Task<AiProviderResponse> GenerateStructuredJsonAsync(AiProviderRequest request, CancellationToken ct = default)
        {
            string json = request.UserPrompt.Contains("INVESTIGATION QUESTION:", StringComparison.Ordinal)
                ? "{\"answer\":\"Grounded chat reply referencing real incident.\",\"citedEvidenceIds\":[\"INT_AI_INC_1\",\"INC_FAKE_CHAT\"],\"aiHypotheses\":[{\"hypothesis\":\"Possible script staging\",\"confidence\":\"Medium\",\"citedEvidenceIds\":[\"INT_AI_INC_1\"]}],\"unverifiedPossibilities\":[\"Could be scheduled maintenance\"],\"recommendedSteps\":[{\"priority\":\"High\",\"category\":\"Investigate\",\"action\":\"Review binary hash manually\",\"rationale\":\"Confirm authenticity\",\"citedEvidenceIds\":[\"INT_AI_INC_1\"]}]}"
                : "{\"explanation\":\"Elevated cmd.exe launch correlated with SecurityEvent.\",\"correlationNarrative\":\"Incident and event occurred within 1 minute.\",\"aiHypotheses\":[{\"hypothesis\":\"Admin command execution\",\"confidence\":\"Medium\",\"citedEvidenceIds\":[\"INT_AI_INC_1\"]}],\"unverifiedPossibilities\":[\"Authorized operator troubleshooting\"],\"mitreAnalysis\":[{\"techniqueId\":\"T1059.003\",\"techniqueName\":\"Windows Command Shell\",\"tactic\":\"Execution\",\"rationale\":\"cmd.exe observed\",\"confidence\":\"Medium\",\"citedEvidenceIds\":[\"INT_AI_INC_1\"]}],\"falsePositiveAssessment\":{\"likelihood\":\"Medium\",\"rationale\":\"Common admin shell\",\"benignExplanations\":[\"Admin CLI\"],\"confirmingChecks\":[\"Verify user intent\"],\"citedEvidenceIds\":[\"INT_AI_INC_1\"]},\"timelineNotes\":[{\"evidenceId\":\"INT_AI_INC_1\",\"note\":\"Primary elevated shell\"}],\"recommendedSteps\":[{\"priority\":\"High\",\"category\":\"Verify\",\"action\":\"Confirm operator initiated cmd.exe\",\"rationale\":\"Validate authorization\",\"citedEvidenceIds\":[\"INT_AI_INC_1\"]}]}";

            return Task.FromResult(new AiProviderResponse(true, json, null, null, 15, ProviderName, request.Model));
        }
    }

    [Fact]
    public async Task AiAnalystController_EndToEnd_StatusTargetsAnalyzeReportAndChat()
    {
        var (tempDir, dbPath, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            await using var db = OpenDb(dbPath);
            var inc = new IncidentRecord
            {
                Id = "INT_AI_INC_1",
                ProcessName = "cmd.exe",
                Pid = 7777,
                ExecutablePath = @"C:\Synthetic\cmd.exe",
                CommandLine = "cmd.exe /c whoami",
                Sha256Hash = new string('c', 64),
                ElevationType = "FullAdmin",
                Timestamp = DateTime.UtcNow.AddSeconds(-30)
            };
            await VaultController.SignAndAnchorIncidentAsync(db, inc, anchorPath, hmacKey, encryptMetadata: false, overrideMediaKey: mediaKey);

            var analyst = new AiSecurityAnalystService(new IntegrationMockAiProvider());
            var controller = new AiAnalystController(db, analyst);

            // 1. Status
            var statusObj = Assert.IsType<OkObjectResult>(await controller.GetStatus(CancellationToken.None));
            var status = Assert.IsType<AiStatusResponse>(statusObj.Value);
            Assert.True(status.Available);
            Assert.False(status.TrustBoundaries.CanTerminateProcesses);
            Assert.True(status.TrustBoundaries.AllActionsRequireHumanAuthorization);

            // 2. Targets
            var targetsObj = Assert.IsType<OkObjectResult>(await controller.GetTargets(CancellationToken.None));
            var targets = Assert.IsType<AiInvestigationTargetsResponse>(targetsObj.Value);
            Assert.Contains(targets.Incidents, i => i.Id == "INT_AI_INC_1");

            // 3. Report (includes full grounded analysis + Markdown export)
            var reportObj = Assert.IsType<OkObjectResult>(await controller.GenerateReport(new AiReportRequest(IncidentId: "INT_AI_INC_1", IncludeLiveContext: false), CancellationToken.None));
            var report = Assert.IsType<AiSecurityReportResponse>(reportObj.Value);
            Assert.True(report.Success);
            Assert.True(report.AiGenerated);
            Assert.Contains("## 2. Verified Facts", report.MarkdownReport);
            Assert.Contains("T1059.003", report.MarkdownReport);

            // 4. Chat with hallucinated ref stripping & explicit EVIDENCE_VALIDATION_FAILED state
            var chatObj = Assert.IsType<OkObjectResult>(await controller.Chat(new AiChatRequest("What happened here?", IncidentId: "INT_AI_INC_1"), CancellationToken.None));
            var chat = Assert.IsType<AiChatResponse>(chatObj.Value);
            Assert.True(chat.AiGenerated);
            Assert.False(chat.Success);
            Assert.False(chat.Validation.ResponseValidated);
            Assert.Equal("EVIDENCE_VALIDATION_FAILED", chat.StatusCode);
            Assert.Contains("INT_AI_INC_1", chat.VerifiedCitations);
            Assert.DoesNotContain("INC_FAKE_CHAT", chat.VerifiedCitations);
            Assert.Contains("INC_FAKE_CHAT", chat.Validation.StrippedHallucinatedRefs);

            // 5. Chat refusing unauthorized action command
            var refusedObj = Assert.IsType<OkObjectResult>(await controller.Chat(new AiChatRequest("Kill PID 7777 now", IncidentId: "INT_AI_INC_1"), CancellationToken.None));
            var refused = Assert.IsType<AiChatResponse>(refusedObj.Value);
            Assert.True(refused.RefusedBySecurityBoundary);
            Assert.Equal("SECURITY_BOUNDARY_REFUSED", refused.StatusCode);
        }
        finally
        {
            CleanupEnv(tempDir);
        }
    }
}
