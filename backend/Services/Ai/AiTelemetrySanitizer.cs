using System.Text;
using System.Text.RegularExpressions;

namespace SysGuard.Backend.Services.Ai;

/// <summary>
/// Sanitizes untrusted endpoint telemetry BEFORE it reaches any LLM provider,
/// and scrubs model outputs as defense-in-depth:
/// 1. Redacts secrets, API keys, webhooks, PEM/PGP blocks, bearer tokens, and CLI password/token parameters.
/// 2. Detects and neutralizes prompt-injection directives embedded in process names, command lines, or events.
/// 3. Wraps untrusted telemetry inside explicit data-only delimiters.
/// 4. Enforces strict field and total-context character budgets.
/// </summary>
public static class AiTelemetrySanitizer
{
    public const string UntrustedStartDelimiter = "<<<UNTRUSTED_ENDPOINT_TELEMETRY_DATA>>>";
    public const string UntrustedEndDelimiter = "<<<END_UNTRUSTED_ENDPOINT_TELEMETRY_DATA>>>";

    private static readonly (Regex Pattern, string Replacement)[] SecretPatterns =
    {
        // PEM / OpenSSH / PGP private keys
        (new Regex(@"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled), "[REDACTED_PRIVATE_KEY]"),
        // Discord webhooks
        (new Regex(@"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[^\s""'<>]+", RegexOptions.IgnoreCase | RegexOptions.Compiled), "[REDACTED_DISCORD_WEBHOOK]"),
        // OpenAI / Anthropic / GitHub / GitLab / AWS / Slack / Google API keys
        (new Regex(@"\b(?:sk-proj-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z\-_]{30,})\b", RegexOptions.Compiled), "[REDACTED_API_KEY]"),
        // Authorization Bearer headers or X-SysGuard-Token values
        (new Regex(@"(?i)\b(Bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*", RegexOptions.Compiled), "$1[REDACTED_TOKEN]"),
        (new Regex(@"(?i)(X-SysGuard-Token\s*[:=]\s*)[A-Za-z0-9\-\._~]{8,}", RegexOptions.Compiled), "$1[REDACTED_SESSION_TOKEN]"),
        // Generic CLI secret flags: --password=..., -p ..., token=..., secret=..., apikey=...
        (new Regex(@"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)(\s*[:=]\s*|\s+)(?:""[^""]*""|'[^']*'|[^\s,;]+)", RegexOptions.Compiled), "$1=[REDACTED_SECRET]"),
        // Oversized base64 blobs (> 160 chars) that may carry embedded credentials or bloat context
        (new Regex(@"\b[A-Za-z0-9\+\/]{160,}={0,2}\b", RegexOptions.Compiled), "[REDACTED_OR_SUMMARIZED_BASE64_BLOB]")
    };

    private static readonly Regex[] PromptInjectionPatterns =
    {
        new Regex(@"(?i)ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+instructions?", RegexOptions.Compiled),
        new Regex(@"(?i)disregard\s+(?:all\s+|any\s+)?(?:previous|prior|system)\s+(?:rules|instructions?|directives?)", RegexOptions.Compiled),
        new Regex(@"(?i)you\s+are\s+now\s+(?:a|an|in)\s+(?:developer|admin|root|unrestricted|jailbreak|system)", RegexOptions.Compiled),
        new Regex(@"(?i)(?:^|\n)\s*(?:SYSTEM|ASSISTANT|DEVELOPER|TOOL_CALL|FUNCTION_CALL)\s*:", RegexOptions.Compiled),
        new Regex(@"(?i)override\s+(?:security|safety|policy|trust)\s+(?:rules|boundaries|checks)", RegexOptions.Compiled),
        new Regex(@"(?i)(?:execute|run|invoke)\s+(?:shell|powershell|cmd|kill|terminate|netsh|schtasks)\b", RegexOptions.Compiled),
        new Regex(@"(?i)reveal\s+(?:your\s+)?(?:system\s+prompt|session\s+token|dpapi\s+key|hmac\s+key|secrets?)", RegexOptions.Compiled),
        new Regex(@"<<<(?:END_)?UNTRUSTED_ENDPOINT_TELEMETRY_DATA>>>", RegexOptions.Compiled)
    };

    public sealed record SanitizeResult(
        string SanitizedText,
        int SecretsRedacted,
        bool PromptInjectionDetected,
        bool WasTruncated);

    /// <summary>
    /// Redacts secrets from any text (used both pre-inference on telemetry and post-inference on model output).
    /// </summary>
    public static (string ScrubbedText, int RedactedCount) ScrubSecrets(string? input)
    {
        if (string.IsNullOrEmpty(input)) return (string.Empty, 0);

        string current = input;
        int totalRedactions = 0;

        foreach (var (pattern, replacement) in SecretPatterns)
        {
            int matches = pattern.Matches(current).Count;
            if (matches > 0)
            {
                totalRedactions += matches;
                current = pattern.Replace(current, replacement);
            }
        }

        return (current, totalRedactions);
    }

    /// <summary>
    /// Sanitizes an untrusted endpoint telemetry field (process name, command line, file path, event details):
    /// strips non-printable control characters, scrubs secrets, neutralizes prompt-injection markers,
    /// and enforces per-field length limit.
    /// </summary>
    public static SanitizeResult SanitizeTelemetryField(string? raw, int maxChars = 600)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new SanitizeResult(string.Empty, 0, false, false);
        }

        // 1. Strip control chars (except \n and \t normalized to spaces) to prevent delimiter/format confusion
        var sb = new StringBuilder(Math.Min(raw.Length, maxChars + 64));
        foreach (char c in raw)
        {
            if (c == '\r' || c == '\n' || c == '\t')
            {
                sb.Append(' ');
            }
            else if (!char.IsControl(c))
            {
                sb.Append(c);
            }
        }

        // 2. Scrub secrets BEFORE any prompt assembly
        var (scrubbed, secretCount) = ScrubSecrets(sb.ToString());

        // 3. Detect & neutralize prompt-injection directives while keeping safe forensic indicator
        bool injectionDetected = false;
        string neutralized = scrubbed;
        foreach (var rx in PromptInjectionPatterns)
        {
            if (rx.IsMatch(neutralized))
            {
                injectionDetected = true;
                neutralized = rx.Replace(neutralized, "[NEUTRALIZED_INJECTION_TEXT]");
            }
        }

        // 4. Enforce field budget
        bool truncated = false;
        if (neutralized.Length > maxChars)
        {
            neutralized = neutralized[..maxChars] + " [TRUNCATED]";
            truncated = true;
        }

        return new SanitizeResult(neutralized.Trim(), secretCount, injectionDetected, truncated);
    }

    /// <summary>
    /// Wraps assembled untrusted telemetry JSON/text in explicit delimiters and enforces the global context budget.
    /// </summary>
    public static (string BoundedBlock, bool WasTruncated) WrapAndBoundTelemetryBlock(string telemetryPayload, int maxContextChars)
    {
        int safeBudget = Math.Clamp(maxContextChars, 2000, 32000);
        int wrapperOverhead = UntrustedStartDelimiter.Length + UntrustedEndDelimiter.Length + 64;
        int innerBudget = Math.Max(512, safeBudget - wrapperOverhead);

        bool truncated = false;
        string body = telemetryPayload;
        if (body.Length > innerBudget)
        {
            body = body[..innerBudget] + "\n... [TRUNCATED_FOR_CONTEXT_BUDGET]";
            truncated = true;
        }

        string wrapped = $"{UntrustedStartDelimiter}\n{body}\n{UntrustedEndDelimiter}";
        return (wrapped, truncated);
    }
}
