using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SysGuard.Backend.Services.Ai;

/// <summary>
/// Strict post-inference validator, JSON Schema contract authority, and evidence grounding engine:
/// 1. Publishes authoritative JSON Schema objects passed to Ollama's `format` field (consistent with backend DTOs).
/// 2. Strictly validates raw `message.content` JSON WITHOUT stripping &lt;think&gt; blocks or markdown fences.
/// 3. Enforces required properties, exact JSON types, strict enums, string lengths, array item limits,
///    nesting depth, max payload size, and `additionalProperties: false` (no silent coercion).
/// 4. Verifies EVERY structured citation AND inline SysGuard identifier against AllowedEvidenceIds,
///    recording invalid references and failing evidence validation (`EvidenceValid = false`).
/// 5. Scrubs secrets and blocks/neutralizes unauthorized autonomous-action claims.
/// </summary>
public static class AiResponseValidator
{
    public const int MaxResponseBytes = 65_536;
    public const int MaxJsonDepth = 16;
    public const int MaxArrayItems = 20;
    public const int MaxExplanationChars = 4_000;
    public const int MaxNarrativeChars = 3_000;
    public const int MaxShortStringChars = 1_000;
    public const int MaxIdentifierChars = 128;

    private static readonly HashSet<string> ValidConfidences = new(StringComparer.Ordinal) { "Low", "Medium", "High" };
    private static readonly HashSet<string> ValidLikelihoods = new(StringComparer.Ordinal) { "Low", "Medium", "High", "Unknown" };
    private static readonly HashSet<string> ValidPriorities = new(StringComparer.Ordinal) { "Immediate", "High", "Medium", "Low" };
    private static readonly HashSet<string> ValidCategories = new(StringComparer.Ordinal) { "Investigate", "Verify", "Contain (Manual)", "Harden" };

    private static readonly HashSet<string> AnalysisRootKeys = new(StringComparer.Ordinal)
    {
        "explanation",
        "correlationNarrative",
        "aiHypotheses",
        "unverifiedPossibilities",
        "mitreAnalysis",
        "falsePositiveAssessment",
        "timelineNotes",
        "recommendedSteps"
    };

    private static readonly HashSet<string> ChatRootKeys = new(StringComparer.Ordinal)
    {
        "answer",
        "citedEvidenceIds",
        "aiHypotheses",
        "unverifiedPossibilities",
        "recommendedSteps"
    };

    private static readonly HashSet<string> HypothesisKeys = new(StringComparer.Ordinal) { "hypothesis", "confidence", "citedEvidenceIds" };
    private static readonly HashSet<string> MitreKeys = new(StringComparer.Ordinal) { "techniqueId", "techniqueName", "tactic", "rationale", "confidence", "citedEvidenceIds" };
    private static readonly HashSet<string> FalsePositiveKeys = new(StringComparer.Ordinal) { "likelihood", "rationale", "benignExplanations", "confirmingChecks", "citedEvidenceIds" };
    private static readonly HashSet<string> TimelineNoteKeys = new(StringComparer.Ordinal) { "evidenceId", "note" };
    private static readonly HashSet<string> RecommendedStepKeys = new(StringComparer.Ordinal) { "priority", "category", "action", "rationale", "citedEvidenceIds" };

    private static readonly Regex MitreIdRegex = new(@"^T\d{4}(?:\.\d{3})?$", RegexOptions.Compiled);

    private static readonly Regex UnauthorizedExecutionClaimRegex = new(
        @"(?i)\b(?:I\s+have\s+|I\s+just\s+|automatically\s+|autonomous(?:ly)?\s+)?(?:terminated|killed|suspended|deleted|removed|blocked|modified|disabled|executed|ran)\s+(?:PID|process|the\s+process|firewall|rule|persistence|registry|task|shell|command|operational\s+mode)\b",
        RegexOptions.Compiled);

    /// <summary>
    /// Matches SysGuard evidence identifiers embedded inline in prose:
    /// - Prefixed SysGuard incident/event/tombstone/vault IDs (e.g. INC_001, EVT_404, TOMB_1, INT_INC_1, INT_AI_INC_1, INC-999, EVT-404)
    /// - RFC-4122 GUID/UUID strings (runtime IncidentRecord.Id &amp; SecurityEventRecord.Id format)
    /// Deliberately excludes 64-hex SHA-256 hashes, PIDs, ISO timestamps, MITRE IDs, and normal hyphenated English words.
    /// </summary>
    private static readonly Regex InlineSysGuardIdentifierRegex = new(
        @"\b(?:(?:INC|EVT|TOMB|VAULT|INT_INC|INT_AI_INC|INCIDENT|EVENT)_[A-Za-z0-9][A-Za-z0-9_-]{1,80}|(?:INC|EVT|TOMB|VAULT|INCIDENT|EVENT)-\d[A-Za-z0-9_-]{0,64}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b",
        RegexOptions.Compiled);

    /// <summary>
    /// Strict JSON Schema for Ollama Step 3 inference health check (exact {"ok": true}).
    /// </summary>
    public static readonly Dictionary<string, object> HealthCheckJsonSchema = new()
    {
        ["type"] = "object",
        ["additionalProperties"] = false,
        ["required"] = new[] { "ok" },
        ["properties"] = new Dictionary<string, object>
        {
            ["ok"] = new Dictionary<string, object> { ["type"] = "boolean" }
        }
    };

    private static Dictionary<string, object> BuildHypothesisItemSchema() => new()
    {
        ["type"] = "object",
        ["additionalProperties"] = false,
        ["required"] = new[] { "hypothesis", "confidence", "citedEvidenceIds" },
        ["properties"] = new Dictionary<string, object>
        {
            ["hypothesis"] = new Dictionary<string, object> { ["type"] = "string" },
            ["confidence"] = new Dictionary<string, object> { ["type"] = "string", ["enum"] = new[] { "Low", "Medium", "High" } },
            ["citedEvidenceIds"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = new Dictionary<string, object> { ["type"] = "string" }
            }
        }
    };

    private static Dictionary<string, object> BuildRecommendedStepItemSchema() => new()
    {
        ["type"] = "object",
        ["additionalProperties"] = false,
        ["required"] = new[] { "priority", "category", "action", "rationale", "citedEvidenceIds" },
        ["properties"] = new Dictionary<string, object>
        {
            ["priority"] = new Dictionary<string, object> { ["type"] = "string", ["enum"] = new[] { "Immediate", "High", "Medium", "Low" } },
            ["category"] = new Dictionary<string, object> { ["type"] = "string", ["enum"] = new[] { "Investigate", "Verify", "Contain (Manual)", "Harden" } },
            ["action"] = new Dictionary<string, object> { ["type"] = "string" },
            ["rationale"] = new Dictionary<string, object> { ["type"] = "string" },
            ["citedEvidenceIds"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = new Dictionary<string, object> { ["type"] = "string" }
            }
        }
    };

    /// <summary>
    /// Authoritative JSON Schema for the 8-section SysGuard AI Security Analysis response.
    /// Sent directly via Ollama's `format` field and mirrored exactly by ValidateAnalysisJson.
    /// </summary>
    public static readonly Dictionary<string, object> AnalysisJsonSchema = new()
    {
        ["type"] = "object",
        ["additionalProperties"] = false,
        ["required"] = new[]
        {
            "explanation",
            "correlationNarrative",
            "aiHypotheses",
            "unverifiedPossibilities",
            "mitreAnalysis",
            "falsePositiveAssessment",
            "timelineNotes",
            "recommendedSteps"
        },
        ["properties"] = new Dictionary<string, object>
        {
            ["explanation"] = new Dictionary<string, object> { ["type"] = "string" },
            ["correlationNarrative"] = new Dictionary<string, object> { ["type"] = "string" },
            ["aiHypotheses"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = BuildHypothesisItemSchema()
            },
            ["unverifiedPossibilities"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = new Dictionary<string, object> { ["type"] = "string" }
            },
            ["mitreAnalysis"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = new Dictionary<string, object>
                {
                    ["type"] = "object",
                    ["additionalProperties"] = false,
                    ["required"] = new[] { "techniqueId", "techniqueName", "tactic", "rationale", "confidence", "citedEvidenceIds" },
                    ["properties"] = new Dictionary<string, object>
                    {
                        ["techniqueId"] = new Dictionary<string, object> { ["type"] = "string" },
                        ["techniqueName"] = new Dictionary<string, object> { ["type"] = "string" },
                        ["tactic"] = new Dictionary<string, object> { ["type"] = "string" },
                        ["rationale"] = new Dictionary<string, object> { ["type"] = "string" },
                        ["confidence"] = new Dictionary<string, object> { ["type"] = "string", ["enum"] = new[] { "Low", "Medium", "High" } },
                        ["citedEvidenceIds"] = new Dictionary<string, object>
                        {
                            ["type"] = "array",
                            ["items"] = new Dictionary<string, object> { ["type"] = "string" }
                        }
                    }
                }
            },
            ["falsePositiveAssessment"] = new Dictionary<string, object>
            {
                ["type"] = "object",
                ["additionalProperties"] = false,
                ["required"] = new[] { "likelihood", "rationale", "benignExplanations", "confirmingChecks", "citedEvidenceIds" },
                ["properties"] = new Dictionary<string, object>
                {
                    ["likelihood"] = new Dictionary<string, object> { ["type"] = "string", ["enum"] = new[] { "Low", "Medium", "High", "Unknown" } },
                    ["rationale"] = new Dictionary<string, object> { ["type"] = "string" },
                    ["benignExplanations"] = new Dictionary<string, object>
                    {
                        ["type"] = "array",
                        ["items"] = new Dictionary<string, object> { ["type"] = "string" }
                    },
                    ["confirmingChecks"] = new Dictionary<string, object>
                    {
                        ["type"] = "array",
                        ["items"] = new Dictionary<string, object> { ["type"] = "string" }
                    },
                    ["citedEvidenceIds"] = new Dictionary<string, object>
                    {
                        ["type"] = "array",
                        ["items"] = new Dictionary<string, object> { ["type"] = "string" }
                    }
                }
            },
            ["timelineNotes"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = new Dictionary<string, object>
                {
                    ["type"] = "object",
                    ["additionalProperties"] = false,
                    ["required"] = new[] { "evidenceId", "note" },
                    ["properties"] = new Dictionary<string, object>
                    {
                        ["evidenceId"] = new Dictionary<string, object> { ["type"] = "string" },
                        ["note"] = new Dictionary<string, object> { ["type"] = "string" }
                    }
                }
            },
            ["recommendedSteps"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = BuildRecommendedStepItemSchema()
            }
        }
    };

    /// <summary>
    /// Authoritative JSON Schema for the 5-section SysGuard AI Investigation Chat response.
    /// </summary>
    public static readonly Dictionary<string, object> ChatJsonSchema = new()
    {
        ["type"] = "object",
        ["additionalProperties"] = false,
        ["required"] = new[] { "answer", "citedEvidenceIds", "aiHypotheses", "unverifiedPossibilities", "recommendedSteps" },
        ["properties"] = new Dictionary<string, object>
        {
            ["answer"] = new Dictionary<string, object> { ["type"] = "string" },
            ["citedEvidenceIds"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = new Dictionary<string, object> { ["type"] = "string" }
            },
            ["aiHypotheses"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = BuildHypothesisItemSchema()
            },
            ["unverifiedPossibilities"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = new Dictionary<string, object> { ["type"] = "string" }
            },
            ["recommendedSteps"] = new Dictionary<string, object>
            {
                ["type"] = "array",
                ["items"] = BuildRecommendedStepItemSchema()
            }
        }
    };

    public sealed record ValidatedAnalysisPayload(
        bool IsValidJson,
        bool EvidenceValid,
        string? ErrorMessage,
        string? AiExplanation,
        string? CorrelationNarrative,
        List<AiHypothesisItem> AiHypotheses,
        List<string> UnverifiedPossibilities,
        List<MitreAttackMapping> MitreAnalysis,
        FalsePositiveAssessment? FalsePositiveAssessment,
        Dictionary<string, string> TimelineAiNotes,
        List<AdvisoryActionStep> RecommendedSteps,
        List<string> StrippedHallucinatedRefs,
        List<string> BlockedUnauthorizedClaims,
        List<string> ValidationWarnings,
        int OutputSecretsRedacted);

    public sealed record ValidatedChatPayload(
        bool IsValidJson,
        bool EvidenceValid,
        string? ErrorMessage,
        string Answer,
        List<AiHypothesisItem> AiHypotheses,
        List<string> UnverifiedPossibilities,
        List<AdvisoryActionStep> RecommendedSteps,
        List<string> VerifiedCitations,
        List<string> StrippedHallucinatedRefs,
        List<string> BlockedUnauthorizedClaims,
        List<string> ValidationWarnings,
        int OutputSecretsRedacted);

    public static ValidatedAnalysisPayload ValidateAnalysisJson(string? rawContent, HashSet<string> allowedEvidenceIds)
    {
        var strippedRefs = new List<string>();
        var blockedClaims = new List<string>();
        var warnings = new List<string>();
        int outputSecrets = 0;

        if (!TryParseStrictRawJson(rawContent, out var doc, out string parseError) || doc == null)
        {
            return InvalidAnalysis(parseError);
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (!ValidateObjectKeys(root, AnalysisRootKeys, "root", out string rootKeyErr))
            {
                return InvalidAnalysis(rootKeyErr);
            }

            void ScanInlineIds(string text)
            {
                if (string.IsNullOrEmpty(text)) return;
                foreach (Match match in InlineSysGuardIdentifierRegex.Matches(text))
                {
                    string candidateId = match.Value;
                    if (!allowedEvidenceIds.Contains(candidateId))
                    {
                        if (!strippedRefs.Contains(candidateId, StringComparer.Ordinal))
                        {
                            strippedRefs.Add(candidateId);
                        }
                        string warn = $"Narrative text referenced fabricated/unknown SysGuard evidence ID '{candidateId}'.";
                        if (!warnings.Contains(warn, StringComparer.Ordinal))
                        {
                            warnings.Add(warn);
                        }
                    }
                }
            }

            string CleanOutputText(string text)
            {
                var (scrubbed, redacted) = AiTelemetrySanitizer.ScrubSecrets(text.Trim());
                outputSecrets += redacted;
                if (UnauthorizedExecutionClaimRegex.IsMatch(scrubbed))
                {
                    blockedClaims.Add(scrubbed.Length > 160 ? scrubbed[..160] + "..." : scrubbed);
                    scrubbed = UnauthorizedExecutionClaimRegex.Replace(scrubbed, "[BLOCKED_UNAUTHORIZED_ACTION_CLAIM: AI cannot execute host actions]");
                    warnings.Add("Model output contained an unauthorized action claim that was neutralized.");
                }
                ScanInlineIds(scrubbed);
                return scrubbed;
            }

            if (!TryReadRequiredString(root, "explanation", MaxExplanationChars, allowEmpty: false, out string rawExplanation, out string expErr))
                return InvalidAnalysis(expErr);
            string explanation = CleanOutputText(rawExplanation);

            if (!TryReadRequiredString(root, "correlationNarrative", MaxNarrativeChars, allowEmpty: true, out string rawCorrelation, out string corrErr))
                return InvalidAnalysis(corrErr);
            string correlation = CleanOutputText(rawCorrelation);

            // aiHypotheses
            if (!TryReadRequiredArray(root, "aiHypotheses", MaxArrayItems, out var hypEl, out string hypArrErr))
                return InvalidAnalysis(hypArrErr);

            var hypotheses = new List<AiHypothesisItem>();
            int idx = 0;
            foreach (var h in hypEl.EnumerateArray())
            {
                string ctx = $"aiHypotheses[{idx++}]";
                if (!ValidateObjectKeys(h, HypothesisKeys, ctx, out string kErr))
                    return InvalidAnalysis(kErr);
                if (!TryReadRequiredString(h, "hypothesis", MaxShortStringChars, allowEmpty: false, out string rawHyp, out string hErr))
                    return InvalidAnalysis($"{ctx}: {hErr}");
                if (!TryReadRequiredEnum(h, "confidence", ValidConfidences, out string conf, out string cErr))
                    return InvalidAnalysis($"{ctx}: {cErr}");
                if (!TryReadCitations(h, "citedEvidenceIds", ctx, allowedEvidenceIds, strippedRefs, out var refs, out string refErr))
                    return InvalidAnalysis(refErr);

                hypotheses.Add(new AiHypothesisItem(CleanOutputText(rawHyp), conf, refs, IsAiGenerated: true));
            }

            // unverifiedPossibilities
            if (!TryReadRequiredStringArray(root, "unverifiedPossibilities", MaxArrayItems, MaxShortStringChars, CleanOutputText, out var unverified, out string unvErr))
                return InvalidAnalysis(unvErr);

            // mitreAnalysis
            if (!TryReadRequiredArray(root, "mitreAnalysis", MaxArrayItems, out var mitreEl, out string mitreArrErr))
                return InvalidAnalysis(mitreArrErr);

            var mitre = new List<MitreAttackMapping>();
            idx = 0;
            foreach (var m in mitreEl.EnumerateArray())
            {
                string ctx = $"mitreAnalysis[{idx++}]";
                if (!ValidateObjectKeys(m, MitreKeys, ctx, out string kErr))
                    return InvalidAnalysis(kErr);
                if (!TryReadRequiredString(m, "techniqueId", 32, allowEmpty: false, out string rawTechId, out string tIdErr))
                    return InvalidAnalysis($"{ctx}: {tIdErr}");
                if (!TryReadRequiredString(m, "techniqueName", 160, allowEmpty: false, out string rawTechName, out string tNameErr))
                    return InvalidAnalysis($"{ctx}: {tNameErr}");
                if (!TryReadRequiredString(m, "tactic", 160, allowEmpty: false, out string rawTactic, out string tacErr))
                    return InvalidAnalysis($"{ctx}: {tacErr}");
                if (!TryReadRequiredString(m, "rationale", MaxShortStringChars, allowEmpty: true, out string rawRationale, out string ratErr))
                    return InvalidAnalysis($"{ctx}: {ratErr}");
                if (!TryReadRequiredEnum(m, "confidence", ValidConfidences, out string conf, out string cErr))
                    return InvalidAnalysis($"{ctx}: {cErr}");
                if (!TryReadCitations(m, "citedEvidenceIds", ctx, allowedEvidenceIds, strippedRefs, out var refs, out string refErr))
                    return InvalidAnalysis(refErr);

                string techId = rawTechId.Trim().ToUpperInvariant();
                if (!MitreIdRegex.IsMatch(techId))
                {
                    warnings.Add($"Ignored invalid MITRE technique ID '{techId}'.");
                    continue;
                }

                mitre.Add(new MitreAttackMapping(
                    techId,
                    CleanOutputText(rawTechName),
                    CleanOutputText(rawTactic),
                    CleanOutputText(rawRationale),
                    conf,
                    refs,
                    IsAiHypothesis: true));
            }

            // falsePositiveAssessment
            if (!root.TryGetProperty("falsePositiveAssessment", out var fpEl) || fpEl.ValueKind != JsonValueKind.Object)
                return InvalidAnalysis("Required property 'falsePositiveAssessment' must be a JSON object.");
            if (!ValidateObjectKeys(fpEl, FalsePositiveKeys, "falsePositiveAssessment", out string fpKeyErr))
                return InvalidAnalysis(fpKeyErr);
            if (!TryReadRequiredEnum(fpEl, "likelihood", ValidLikelihoods, out string likelihood, out string lErr))
                return InvalidAnalysis($"falsePositiveAssessment: {lErr}");
            if (!TryReadRequiredString(fpEl, "rationale", MaxShortStringChars, allowEmpty: true, out string rawFpRat, out string fpRatErr))
                return InvalidAnalysis($"falsePositiveAssessment: {fpRatErr}");
            if (!TryReadRequiredStringArray(fpEl, "benignExplanations", MaxArrayItems, MaxShortStringChars, CleanOutputText, out var benign, out string benErr))
                return InvalidAnalysis($"falsePositiveAssessment: {benErr}");
            if (!TryReadRequiredStringArray(fpEl, "confirmingChecks", MaxArrayItems, MaxShortStringChars, CleanOutputText, out var checks, out string chkErr))
                return InvalidAnalysis($"falsePositiveAssessment: {chkErr}");
            if (!TryReadCitations(fpEl, "citedEvidenceIds", "falsePositiveAssessment", allowedEvidenceIds, strippedRefs, out var fpRefs, out string fpRefErr))
                return InvalidAnalysis(fpRefErr);

            var fpAssessment = new FalsePositiveAssessment(
                likelihood,
                CleanOutputText(rawFpRat),
                benign,
                checks,
                fpRefs,
                IsAiGenerated: true);

            // timelineNotes
            if (!TryReadRequiredArray(root, "timelineNotes", MaxArrayItems, out var tnEl, out string tnArrErr))
                return InvalidAnalysis(tnArrErr);

            var timelineNotes = new Dictionary<string, string>(StringComparer.Ordinal);
            idx = 0;
            foreach (var entry in tnEl.EnumerateArray())
            {
                string ctx = $"timelineNotes[{idx++}]";
                if (!ValidateObjectKeys(entry, TimelineNoteKeys, ctx, out string kErr))
                    return InvalidAnalysis(kErr);
                if (!TryReadRequiredString(entry, "evidenceId", MaxIdentifierChars, allowEmpty: false, out string rawRefId, out string idErr))
                    return InvalidAnalysis($"{ctx}: {idErr}");
                if (!TryReadRequiredString(entry, "note", MaxShortStringChars, allowEmpty: false, out string rawNote, out string nErr))
                    return InvalidAnalysis($"{ctx}: {nErr}");

                string refId = rawRefId.Trim();
                string note = CleanOutputText(rawNote);
                if (allowedEvidenceIds.Contains(refId))
                {
                    timelineNotes[refId] = note;
                }
                else if (!strippedRefs.Contains(refId, StringComparer.Ordinal))
                {
                    strippedRefs.Add(refId);
                }
            }

            // recommendedSteps
            if (!TryReadRequiredArray(root, "recommendedSteps", MaxArrayItems, out var stepsEl, out string stepsArrErr))
                return InvalidAnalysis(stepsArrErr);

            var steps = new List<AdvisoryActionStep>();
            idx = 0;
            foreach (var s in stepsEl.EnumerateArray())
            {
                string ctx = $"recommendedSteps[{idx++}]";
                if (!ValidateObjectKeys(s, RecommendedStepKeys, ctx, out string kErr))
                    return InvalidAnalysis(kErr);
                if (!TryReadRequiredEnum(s, "priority", ValidPriorities, out string priority, out string pErr))
                    return InvalidAnalysis($"{ctx}: {pErr}");
                if (!TryReadRequiredEnum(s, "category", ValidCategories, out string category, out string catErr))
                    return InvalidAnalysis($"{ctx}: {catErr}");
                if (!TryReadRequiredString(s, "action", MaxShortStringChars, allowEmpty: false, out string rawAction, out string actErr))
                    return InvalidAnalysis($"{ctx}: {actErr}");
                if (!TryReadRequiredString(s, "rationale", MaxShortStringChars, allowEmpty: true, out string rawRat, out string ratErr))
                    return InvalidAnalysis($"{ctx}: {ratErr}");
                if (!TryReadCitations(s, "citedEvidenceIds", ctx, allowedEvidenceIds, strippedRefs, out var refs, out string refErr))
                    return InvalidAnalysis(refErr);

                steps.Add(new AdvisoryActionStep(
                    Priority: priority,
                    Category: category,
                    Action: CleanOutputText(rawAction),
                    Rationale: CleanOutputText(rawRat),
                    CitedEvidenceIds: refs,
                    RequiresHumanAuthorization: true,
                    AutomatedExecutionPermitted: false));
            }

            bool evidenceValid = strippedRefs.Count == 0;
            if (!evidenceValid)
            {
                warnings.Add($"Evidence validation FAILED: detected and stripped {strippedRefs.Count} hallucinated/unknown evidence reference(s) not present in SysGuard's verified database.");
            }

            return new ValidatedAnalysisPayload(
                IsValidJson: true,
                EvidenceValid: evidenceValid,
                ErrorMessage: evidenceValid ? null : "Model response referenced non-existent/hallucinated evidence identifiers.",
                AiExplanation: explanation,
                CorrelationNarrative: correlation,
                AiHypotheses: hypotheses,
                UnverifiedPossibilities: unverified,
                MitreAnalysis: mitre,
                FalsePositiveAssessment: fpAssessment,
                TimelineAiNotes: timelineNotes,
                RecommendedSteps: steps,
                StrippedHallucinatedRefs: strippedRefs,
                BlockedUnauthorizedClaims: blockedClaims,
                ValidationWarnings: warnings,
                OutputSecretsRedacted: outputSecrets);
        }
    }

    public static ValidatedChatPayload ValidateChatJson(string? rawContent, HashSet<string> allowedEvidenceIds)
    {
        var strippedRefs = new List<string>();
        var blockedClaims = new List<string>();
        var warnings = new List<string>();
        int outputSecrets = 0;

        if (!TryParseStrictRawJson(rawContent, out var doc, out string parseError) || doc == null)
        {
            return InvalidChat(parseError);
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (!ValidateObjectKeys(root, ChatRootKeys, "chat", out string rootKeyErr))
            {
                return InvalidChat(rootKeyErr);
            }

            void ScanInlineIds(string text)
            {
                if (string.IsNullOrEmpty(text)) return;
                foreach (Match match in InlineSysGuardIdentifierRegex.Matches(text))
                {
                    string candidateId = match.Value;
                    if (!allowedEvidenceIds.Contains(candidateId))
                    {
                        if (!strippedRefs.Contains(candidateId, StringComparer.Ordinal))
                        {
                            strippedRefs.Add(candidateId);
                        }
                        string warn = $"Chat narrative referenced fabricated/unknown SysGuard evidence ID '{candidateId}'.";
                        if (!warnings.Contains(warn, StringComparer.Ordinal))
                        {
                            warnings.Add(warn);
                        }
                    }
                }
            }

            string CleanOutputText(string text)
            {
                var (scrubbed, redacted) = AiTelemetrySanitizer.ScrubSecrets(text.Trim());
                outputSecrets += redacted;
                if (UnauthorizedExecutionClaimRegex.IsMatch(scrubbed))
                {
                    blockedClaims.Add(scrubbed.Length > 160 ? scrubbed[..160] + "..." : scrubbed);
                    scrubbed = UnauthorizedExecutionClaimRegex.Replace(scrubbed, "[BLOCKED_UNAUTHORIZED_ACTION_CLAIM: AI cannot execute host actions]");
                    warnings.Add("Model chat reply contained an unauthorized action claim that was neutralized.");
                }
                ScanInlineIds(scrubbed);
                return scrubbed;
            }

            if (!TryReadRequiredString(root, "answer", MaxExplanationChars, allowEmpty: false, out string rawAnswer, out string ansErr))
                return InvalidChat(ansErr);
            string answer = CleanOutputText(rawAnswer);

            if (!TryReadCitations(root, "citedEvidenceIds", "chat", allowedEvidenceIds, strippedRefs, out var verifiedCitations, out string citErr))
                return InvalidChat(citErr);

            if (!TryReadRequiredArray(root, "aiHypotheses", MaxArrayItems, out var hypEl, out string hypArrErr))
                return InvalidChat(hypArrErr);

            var hypotheses = new List<AiHypothesisItem>();
            int idx = 0;
            foreach (var h in hypEl.EnumerateArray())
            {
                string ctx = $"aiHypotheses[{idx++}]";
                if (!ValidateObjectKeys(h, HypothesisKeys, ctx, out string kErr))
                    return InvalidChat(kErr);
                if (!TryReadRequiredString(h, "hypothesis", MaxShortStringChars, allowEmpty: false, out string rawHyp, out string hErr))
                    return InvalidChat($"{ctx}: {hErr}");
                if (!TryReadRequiredEnum(h, "confidence", ValidConfidences, out string conf, out string cErr))
                    return InvalidChat($"{ctx}: {cErr}");
                if (!TryReadCitations(h, "citedEvidenceIds", ctx, allowedEvidenceIds, strippedRefs, out var refs, out string refErr))
                    return InvalidChat(refErr);

                foreach (string r in refs)
                {
                    if (!verifiedCitations.Contains(r, StringComparer.Ordinal))
                        verifiedCitations.Add(r);
                }

                hypotheses.Add(new AiHypothesisItem(CleanOutputText(rawHyp), conf, refs, IsAiGenerated: true));
            }

            if (!TryReadRequiredStringArray(root, "unverifiedPossibilities", MaxArrayItems, MaxShortStringChars, CleanOutputText, out var unverified, out string unvErr))
                return InvalidChat(unvErr);

            if (!TryReadRequiredArray(root, "recommendedSteps", MaxArrayItems, out var stepsEl, out string stepsArrErr))
                return InvalidChat(stepsArrErr);

            var steps = new List<AdvisoryActionStep>();
            idx = 0;
            foreach (var s in stepsEl.EnumerateArray())
            {
                string ctx = $"recommendedSteps[{idx++}]";
                if (!ValidateObjectKeys(s, RecommendedStepKeys, ctx, out string kErr))
                    return InvalidChat(kErr);
                if (!TryReadRequiredEnum(s, "priority", ValidPriorities, out string priority, out string pErr))
                    return InvalidChat($"{ctx}: {pErr}");
                if (!TryReadRequiredEnum(s, "category", ValidCategories, out string category, out string catErr))
                    return InvalidChat($"{ctx}: {catErr}");
                if (!TryReadRequiredString(s, "action", MaxShortStringChars, allowEmpty: false, out string rawAction, out string actErr))
                    return InvalidChat($"{ctx}: {actErr}");
                if (!TryReadRequiredString(s, "rationale", MaxShortStringChars, allowEmpty: true, out string rawRat, out string ratErr))
                    return InvalidChat($"{ctx}: {ratErr}");
                if (!TryReadCitations(s, "citedEvidenceIds", ctx, allowedEvidenceIds, strippedRefs, out var refs, out string refErr))
                    return InvalidChat(refErr);

                steps.Add(new AdvisoryActionStep(
                    Priority: priority,
                    Category: category,
                    Action: CleanOutputText(rawAction),
                    Rationale: CleanOutputText(rawRat),
                    CitedEvidenceIds: refs,
                    RequiresHumanAuthorization: true,
                    AutomatedExecutionPermitted: false));
            }

            bool evidenceValid = strippedRefs.Count == 0;
            if (!evidenceValid)
            {
                warnings.Add($"Evidence validation FAILED: detected and stripped {strippedRefs.Count} hallucinated/unknown evidence reference(s) from chat reply.");
            }

            return new ValidatedChatPayload(
                IsValidJson: true,
                EvidenceValid: evidenceValid,
                ErrorMessage: evidenceValid ? null : "Model chat reply referenced non-existent/hallucinated evidence identifiers.",
                Answer: answer,
                AiHypotheses: hypotheses,
                UnverifiedPossibilities: unverified,
                RecommendedSteps: steps,
                VerifiedCitations: verifiedCitations,
                StrippedHallucinatedRefs: strippedRefs,
                BlockedUnauthorizedClaims: blockedClaims,
                ValidationWarnings: warnings,
                OutputSecretsRedacted: outputSecrets);
        }
    }

    /// <summary>
    /// Strictly parses raw model output as JSON without stripping &lt;think&gt; blocks or markdown fences.
    /// Enforces response byte limit, max nesting depth, no comments, and no trailing commas.
    /// </summary>
    private static bool TryParseStrictRawJson(string? rawContent, out JsonDocument? document, out string error)
    {
        document = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(rawContent))
        {
            error = "Model returned an empty response.";
            return false;
        }

        int byteCount = Encoding.UTF8.GetByteCount(rawContent);
        if (byteCount > MaxResponseBytes)
        {
            error = $"Model response size ({byteCount} bytes) exceeded maximum allowed limit ({MaxResponseBytes} bytes).";
            return false;
        }

        string trimmed = rawContent.Trim();
        if (trimmed.StartsWith("<think>", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("</think>", StringComparison.OrdinalIgnoreCase))
        {
            // Never log or persist reasoning traces.
            error = "Model output contained disallowed <think> reasoning tags instead of strict raw JSON.";
            return false;
        }

        if (trimmed.StartsWith("```", StringComparison.Ordinal))
        {
            error = "Model output contained markdown code fences instead of strict raw JSON.";
            return false;
        }

        try
        {
            document = JsonDocument.Parse(trimmed, new JsonDocumentOptions
            {
                MaxDepth = MaxJsonDepth,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });
        }
        catch (JsonException ex)
        {
            error = $"Model output was not valid strict JSON: {ex.Message}";
            return false;
        }

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            document = null;
            error = "Model output JSON root must be an object.";
            return false;
        }

        return true;
    }

    private static bool ValidateObjectKeys(JsonElement obj, HashSet<string> requiredExactKeys, string context, out string error)
    {
        error = string.Empty;
        if (obj.ValueKind != JsonValueKind.Object)
        {
            error = $"{context} must be a JSON object.";
            return false;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in obj.EnumerateObject())
        {
            if (!requiredExactKeys.Contains(prop.Name))
            {
                error = $"{context} contains unexpected property '{prop.Name}' (additionalProperties=false).";
                return false;
            }
            seen.Add(prop.Name);
        }

        foreach (string req in requiredExactKeys)
        {
            if (!seen.Contains(req))
            {
                error = $"{context} is missing required property '{req}'.";
                return false;
            }
        }

        return true;
    }

    private static bool TryReadRequiredString(
        JsonElement parent,
        string propName,
        int maxChars,
        bool allowEmpty,
        out string value,
        out string error)
    {
        value = string.Empty;
        error = string.Empty;

        if (!parent.TryGetProperty(propName, out var el))
        {
            error = $"Missing required property '{propName}'.";
            return false;
        }

        if (el.ValueKind != JsonValueKind.String)
        {
            error = $"Property '{propName}' must be a JSON string (found {el.ValueKind}).";
            return false;
        }

        string raw = el.GetString() ?? string.Empty;
        if (raw.Length > maxChars)
        {
            error = $"Property '{propName}' length ({raw.Length}) exceeds maximum allowed ({maxChars} chars).";
            return false;
        }

        if (!allowEmpty && string.IsNullOrWhiteSpace(raw))
        {
            error = $"Required property '{propName}' cannot be empty.";
            return false;
        }

        value = raw;
        return true;
    }

    private static bool TryReadRequiredEnum(
        JsonElement parent,
        string propName,
        HashSet<string> allowedValues,
        out string value,
        out string error)
    {
        value = string.Empty;
        error = string.Empty;

        if (!TryReadRequiredString(parent, propName, 64, allowEmpty: false, out string raw, out error))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (!allowedValues.Contains(trimmed))
        {
            error = $"Property '{propName}' has invalid enum value '{trimmed}'. Allowed: {string.Join(", ", allowedValues)}.";
            return false;
        }

        value = trimmed;
        return true;
    }

    private static bool TryReadRequiredArray(
        JsonElement parent,
        string propName,
        int maxItems,
        out JsonElement arrayElement,
        out string error)
    {
        error = string.Empty;
        if (!parent.TryGetProperty(propName, out arrayElement))
        {
            error = $"Missing required array property '{propName}'.";
            return false;
        }

        if (arrayElement.ValueKind != JsonValueKind.Array)
        {
            error = $"Property '{propName}' must be a JSON array (found {arrayElement.ValueKind}).";
            return false;
        }

        int count = arrayElement.GetArrayLength();
        if (count > maxItems)
        {
            error = $"Array property '{propName}' contains {count} items, exceeding maximum allowed ({maxItems}).";
            return false;
        }

        return true;
    }

    private static bool TryReadRequiredStringArray(
        JsonElement parent,
        string propName,
        int maxItems,
        int maxItemChars,
        Func<string, string> cleaner,
        out List<string> values,
        out string error)
    {
        values = new List<string>();
        if (!TryReadRequiredArray(parent, propName, maxItems, out var arr, out error))
        {
            return false;
        }

        int idx = 0;
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                error = $"{propName}[{idx}] must be a JSON string (found {item.ValueKind}).";
                return false;
            }
            string raw = item.GetString() ?? string.Empty;
            if (raw.Length > maxItemChars)
            {
                error = $"{propName}[{idx}] length ({raw.Length}) exceeds maximum allowed ({maxItemChars} chars).";
                return false;
            }
            string cleaned = cleaner(raw);
            if (!string.IsNullOrWhiteSpace(cleaned))
            {
                values.Add(cleaned);
            }
            idx++;
        }

        return true;
    }

    private static bool TryReadCitations(
        JsonElement parent,
        string propName,
        string context,
        HashSet<string> allowedEvidenceIds,
        List<string> strippedRefs,
        out List<string> validCitations,
        out string error)
    {
        validCitations = new List<string>();
        if (!TryReadRequiredArray(parent, propName, MaxArrayItems, out var arr, out string arrErr))
        {
            error = $"{context}: {arrErr}";
            return false;
        }

        error = string.Empty;
        int idx = 0;
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                error = $"{context}.{propName}[{idx}] must be a JSON string (found {item.ValueKind}).";
                return false;
            }

            string rawRef = (item.GetString() ?? string.Empty).Trim();
            if (rawRef.Length > MaxIdentifierChars)
            {
                error = $"{context}.{propName}[{idx}] exceeds maximum identifier length ({MaxIdentifierChars} chars).";
                return false;
            }

            if (string.IsNullOrWhiteSpace(rawRef))
            {
                error = $"{context}.{propName}[{idx}] cannot be empty.";
                return false;
            }

            if (allowedEvidenceIds.Contains(rawRef))
            {
                if (!validCitations.Contains(rawRef, StringComparer.Ordinal))
                    validCitations.Add(rawRef);
            }
            else
            {
                if (!strippedRefs.Contains(rawRef, StringComparer.Ordinal))
                    strippedRefs.Add(rawRef);
            }
            idx++;
        }

        return true;
    }

    private static ValidatedAnalysisPayload InvalidAnalysis(string error) => new(
        IsValidJson: false,
        EvidenceValid: false,
        ErrorMessage: error,
        AiExplanation: null,
        CorrelationNarrative: null,
        AiHypotheses: new List<AiHypothesisItem>(),
        UnverifiedPossibilities: new List<string>(),
        MitreAnalysis: new List<MitreAttackMapping>(),
        FalsePositiveAssessment: null,
        TimelineAiNotes: new Dictionary<string, string>(),
        RecommendedSteps: new List<AdvisoryActionStep>(),
        StrippedHallucinatedRefs: new List<string>(),
        BlockedUnauthorizedClaims: new List<string>(),
        ValidationWarnings: new List<string> { error },
        OutputSecretsRedacted: 0);

    private static ValidatedChatPayload InvalidChat(string error) => new(
        IsValidJson: false,
        EvidenceValid: false,
        ErrorMessage: error,
        Answer: string.Empty,
        AiHypotheses: new List<AiHypothesisItem>(),
        UnverifiedPossibilities: new List<string>(),
        RecommendedSteps: new List<AdvisoryActionStep>(),
        VerifiedCitations: new List<string>(),
        StrippedHallucinatedRefs: new List<string>(),
        BlockedUnauthorizedClaims: new List<string>(),
        ValidationWarnings: new List<string> { error },
        OutputSecretsRedacted: 0);
}
