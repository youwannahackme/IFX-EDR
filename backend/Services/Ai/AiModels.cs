using System.Text.Json.Serialization;

namespace SysGuard.Backend.Services.Ai;

public sealed record AiRuntimeConfig(
    bool Enabled,
    string Provider,
    string EndpointUrl,
    string Model,
    int TimeoutSeconds,
    int MaxContextChars,
    int MaxOutputTokens = 1024);

public sealed record AiProviderHealth(
    bool Available,
    string ProviderName,
    string EndpointUrl,
    string ConfiguredModel,
    bool ConfiguredModelInstalled,
    List<string> AvailableModels,
    string? ErrorCode = null,
    string? Message = null,
    bool EndpointReachable = false,
    bool InferenceHealthCheckPassed = false);

public sealed record AiStatusResponse(
    bool Enabled,
    bool Available,
    string ProviderName,
    string EndpointUrl,
    string ConfiguredModel,
    bool ConfiguredModelInstalled,
    List<string> AvailableModels,
    int TimeoutSeconds,
    int MaxContextChars,
    string StatusCode,
    string Message,
    AiTrustBoundarySummary TrustBoundaries,
    int MaxOutputTokens = 1024,
    bool EndpointReachable = false,
    bool InferenceHealthCheckPassed = false);

public sealed record AiTrustBoundarySummary(
    bool LocalInferenceOnly,
    bool CanExecuteShellCommands,
    bool CanTerminateProcesses,
    bool CanModifyFirewall,
    bool CanDeletePersistence,
    bool CanChangeOperationalMode,
    bool CanUploadForensicMedia,
    bool AllActionsRequireHumanAuthorization);

public sealed record AiProviderRequest(
    string SystemPrompt,
    string UserPrompt,
    string Model,
    string EndpointUrl,
    int TimeoutSeconds,
    bool ExpectJsonObject = true,
    double Temperature = 0.1,
    int MaxOutputTokens = 1024,
    object? JsonSchema = null);

public sealed record AiProviderResponse(
    bool Success,
    string? RawContent,
    string? ErrorCode,
    string? ErrorMessage,
    long LatencyMs,
    string ProviderName,
    string ModelUsed);

public sealed record VerifiedEvidenceItem(
    string EvidenceId,
    string Kind, // "INCIDENT" | "SECURITY_EVENT"
    DateTime TimestampUtc,
    string SourceModule,
    string Severity,
    string Summary);

public sealed record VerifiedFactItem(
    string Statement,
    string EvidenceId,
    string Source);

public sealed record DetectionEngineFindingItem(
    string RuleOrDetector,
    string Severity,
    string Details,
    string EvidenceId);

public sealed record AiHypothesisItem(
    string Hypothesis,
    string Confidence, // "Low" | "Medium" | "High"
    List<string> CitedEvidenceIds,
    bool IsAiGenerated = true);

public sealed record MitreAttackMapping(
    string TechniqueId,
    string TechniqueName,
    string Tactic,
    string Rationale,
    string Confidence,
    List<string> CitedEvidenceIds,
    bool IsAiHypothesis = true);

public sealed record FalsePositiveAssessment(
    string Likelihood, // "Low" | "Medium" | "High" | "Unknown"
    string Rationale,
    List<string> BenignExplanations,
    List<string> ConfirmingChecks,
    List<string> CitedEvidenceIds,
    bool IsAiGenerated = true);

public sealed record GroundedTimelineEntry(
    DateTime TimestampUtc,
    string EvidenceId,
    string Source,
    string EventSummary,
    string? AiContextNote,
    bool IsVerifiedRecord = true);

public sealed record AdvisoryActionStep(
    string Priority, // "Immediate" | "High" | "Medium" | "Low"
    string Category, // "Investigate" | "Verify" | "Contain (Manual)" | "Harden"
    string Action,
    string Rationale,
    List<string> CitedEvidenceIds,
    bool RequiresHumanAuthorization = true,
    bool AutomatedExecutionPermitted = false);

public sealed record AiValidationMetadata(
    bool ResponseValidated,
    bool PromptInjectionDetectedInTelemetry,
    int SecretsRedactedCount,
    bool ContextTruncated,
    int ContextCharsSent,
    int ContextBudgetChars,
    List<string> StrippedHallucinatedRefs,
    List<string> BlockedUnauthorizedClaims,
    List<string> ValidationWarnings);

public sealed record AiAnalyzeRequest(
    string? IncidentId = null,
    string? EventId = null,
    bool IncludeLiveContext = true);

public sealed record AiAnalysisResponse(
    bool Success,
    bool AiGenerated,
    string StatusCode, // "OK" | "AI_DISABLED" | "OFFLINE" | "OLLAMA_UNAVAILABLE" | "MODEL_TIMEOUT" | "INVALID_MODEL_JSON" | "EVIDENCE_VALIDATION_FAILED" | "TARGET_NOT_FOUND" | "TOMBSTONE_NOT_ANALYZABLE" | "PROVIDER_BLOCKED" | "ENDPOINT_BLOCKED" | "REDIRECT_BLOCKED" | "INVALID_MODEL_NAME"
    string Message,
    string? TargetId,
    string? TargetKind,
    string ProviderName,
    string ModelUsed,
    long LatencyMs,
    // 4-tier epistemic separation
    List<VerifiedFactItem> VerifiedFacts,
    List<DetectionEngineFindingItem> DetectionEngineFindings,
    string? AiExplanation,
    List<AiHypothesisItem> AiHypotheses,
    List<string> UnverifiedPossibilities,
    // Structured analytical outputs
    string? CorrelationNarrative,
    List<MitreAttackMapping> MitreAnalysis,
    FalsePositiveAssessment? FalsePositiveAssessment,
    List<GroundedTimelineEntry> Timeline,
    List<AdvisoryActionStep> RecommendedSteps,
    List<VerifiedEvidenceItem> VerifiedEvidenceIndex,
    AiValidationMetadata Validation);

public sealed record AiReportRequest(
    string? IncidentId = null,
    string? EventId = null,
    bool IncludeLiveContext = true);

public sealed record AiSecurityReportResponse(
    bool Success,
    bool AiGenerated,
    string StatusCode,
    string Message,
    string ReportId,
    DateTime GeneratedAtUtc,
    string ExecutiveSummary,
    AiAnalysisResponse Analysis,
    string MarkdownReport);

public sealed record AiChatHistoryTurn(
    string Role, // "user" | "assistant"
    string Content);

public sealed record AiChatRequest(
    string Question,
    string? IncidentId = null,
    string? EventId = null,
    List<AiChatHistoryTurn>? History = null);

public sealed record AiChatResponse(
    bool Success,
    bool AiGenerated,
    bool RefusedBySecurityBoundary,
    string StatusCode,
    string Answer,
    List<VerifiedFactItem> VerifiedFactsReferenced,
    List<AiHypothesisItem> AiHypotheses,
    List<string> UnverifiedPossibilities,
    List<AdvisoryActionStep> RecommendedSteps,
    List<string> VerifiedCitations,
    List<VerifiedEvidenceItem> AvailableEvidenceIndex,
    AiValidationMetadata Validation,
    string ProviderName,
    string ModelUsed,
    long LatencyMs);

public sealed record AiInvestigationTargetsResponse(
    List<AiTargetSummary> Incidents,
    List<AiTargetSummary> RecentEvents);

public sealed record AiTargetSummary(
    string Id,
    string Kind, // "INCIDENT" | "SECURITY_EVENT"
    string Title,
    string Subtitle,
    string Severity,
    DateTime TimestampUtc,
    string? CorrelatedIncidentId = null);

public sealed record AssembledAiContext(
    string TargetId,
    string TargetKind,
    List<VerifiedFactItem> VerifiedFacts,
    List<DetectionEngineFindingItem> DetectionEngineFindings,
    List<GroundedTimelineEntry> DeterministicTimeline,
    List<VerifiedEvidenceItem> EvidenceItems,
    HashSet<string> AllowedEvidenceIds,
    string SanitizedPromptBlock,
    int SecretsRedactedCount,
    bool PromptInjectionDetected,
    bool ContextTruncated,
    int ContextCharsSent,
    int ContextBudgetChars);
