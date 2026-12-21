using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;

namespace SysGuard.Backend.Services.Ai;

/// <summary>
/// Local-only Ollama inference provider (default model: qwen3:8b).
/// Enforces:
/// - Hardened named HttpClient (AllowAutoRedirect=false, UseProxy=false, UseCookies=false, UseDefaultCredentials=false)
/// - Singleton-safe IHttpClientFactory usage (no captive transient HttpClient)
/// - Strict IP-literal loopback endpoint validation (http://127.0.0.1:11434 or http://[::1]:11434 ONLY)
/// - Strict local provider allowlist ("ollama" only; cloud providers rejected)
/// - Strict model identifier validation and exact :latest-normalized tag matching (no prefix matching)
/// - Strict 3-stage health verification with {"ok":true} JSON validation and thread-safe epoch-based cache invalidation
/// - Authoritative JSON Schema enforcement via Ollama's format field with think=false
/// </summary>
public sealed class OllamaInferenceProvider : IAiInferenceProvider
{
    public const string HttpClientName = "SysGuard.OllamaLocal";
    public const string DefaultEndpoint = "http://127.0.0.1:11434";
    public const string DefaultModel = "qwen3:8b";
    public const int ApprovedOllamaPort = 11434;
    public const int SysGuardPort = 5050;
    public const int DefaultMaxOutputTokens = 1024;
    public const int MaxModelNameLength = 100;
    public const int MaxRawHttpEnvelopeBytes = 512 * 1024;

    private static readonly TimeSpan HealthCacheTtl = TimeSpan.FromMinutes(5);

    private static readonly Regex ValidModelNameRegex = new(
        @"^[a-zA-Z0-9][a-zA-Z0-9._-]*(?:/[a-zA-Z0-9][a-zA-Z0-9._-]*){0,2}(?::[a-zA-Z0-9][a-zA-Z0-9._-]*)?$",
        RegexOptions.Compiled);

    private readonly object _cacheLock = new();
    private readonly Dictionary<string, (DateTime ExpiresAtUtc, long Epoch)> _verifiedInferenceCache = new(StringComparer.OrdinalIgnoreCase);
    private long _cacheEpoch;

    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _injectedHttpClient;

    public string ProviderName => "Ollama (Local)";

    /// <summary>
    /// Creates the hardened primary HTTP message handler used for all local Ollama calls.
    /// Explicitly disables automatic redirects, proxies, cookies, and default credentials.
    /// </summary>
    public static HttpClientHandler CreateHardenedHttpMessageHandler() => new()
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        Proxy = null,
        UseCookies = false,
        UseDefaultCredentials = false,
        PreAuthenticate = false
    };

    /// <summary>
    /// Registers the dedicated named Ollama HttpClient and lifetime-compatible singleton provider.
    /// </summary>
    public static IServiceCollection RegisterServices(IServiceCollection services)
    {
        services.AddHttpClient(HttpClientName, client =>
        {
            // Per-request CancellationTokenSource controls exact configurable timeout.
            client.Timeout = Timeout.InfiniteTimeSpan;
        })
        .ConfigurePrimaryHttpMessageHandler(CreateHardenedHttpMessageHandler);

        services.AddSingleton<IAiInferenceProvider>(sp =>
            new OllamaInferenceProvider(sp.GetRequiredService<IHttpClientFactory>()));
        return services;
    }

    [ActivatorUtilitiesConstructor]
    public OllamaInferenceProvider(IHttpClientFactory httpClientFactory)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
    }

    /// <summary>
    /// Direct HttpClient constructor retained for isolated unit tests with custom HttpMessageHandlers.
    /// Production DI always resolves the IHttpClientFactory constructor above.
    /// </summary>
    public OllamaInferenceProvider(HttpClient http)
    {
        _injectedHttpClient = http ?? throw new ArgumentNullException(nameof(http));
        _injectedHttpClient.Timeout = Timeout.InfiniteTimeSpan;
    }

    private (HttpClient Client, bool ShouldDispose) AcquireClient()
    {
        if (_httpClientFactory != null)
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            return (client, true);
        }

        return (_injectedHttpClient!, false);
    }

    public void ClearHealthCache()
    {
        lock (_cacheLock)
        {
            _cacheEpoch++;
            _verifiedInferenceCache.Clear();
        }
    }

    private void InvalidateHealthCacheForFailure(string? cacheKey)
    {
        lock (_cacheLock)
        {
            _cacheEpoch++;
            if (!string.IsNullOrWhiteSpace(cacheKey))
            {
                _verifiedInferenceCache.Remove(cacheKey);
            }
            else
            {
                _verifiedInferenceCache.Clear();
            }
        }
    }

    private static string BuildCacheKey(Uri baseUri, string normalizedModel)
        => $"{baseUri.Authority}|{normalizedModel}";

    /// <summary>
    /// Enforces strictly local provider allowlist; explicitly rejects cloud providers.
    /// </summary>
    public static bool IsAllowedLocalProvider(string? provider, out string error)
    {
        error = string.Empty;
        string norm = (provider ?? string.Empty).Trim().ToLowerInvariant();
        if (norm == "ollama") return true;

        error = $"Provider '{provider}' is not permitted. Only local 'ollama' inference is enabled; cloud providers (Ollama Cloud, OpenAI, Gemini, Claude, external APIs) are strictly prohibited without explicit approval.";
        return false;
    }

    /// <summary>
    /// Validates a local Ollama model identifier and deterministically normalizes tagless names to :latest.
    /// Rejects empty values, whitespace, control characters, traversal sequences, overlength input, and invalid punctuation.
    /// </summary>
    public static bool IsValidModelName(string? model, out string normalizedModel, out string error)
    {
        normalizedModel = string.Empty;
        error = string.Empty;

        if (string.IsNullOrEmpty(model))
        {
            error = "AI model name cannot be empty.";
            return false;
        }

        if (model.Length > MaxModelNameLength)
        {
            error = $"AI model name exceeds maximum length of {MaxModelNameLength} characters.";
            return false;
        }

        if (model.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            error = "AI model name must not contain whitespace or control characters.";
            return false;
        }

        if (model.Contains("..", StringComparison.Ordinal) || model.Contains("//", StringComparison.Ordinal))
        {
            error = "AI model name contains prohibited path sequence.";
            return false;
        }

        if (!ValidModelNameRegex.IsMatch(model))
        {
            error = "AI model name contains invalid characters or malformed tag format. Expected format such as 'qwen3:8b' or 'namespace/model:tag'.";
            return false;
        }

        normalizedModel = NormalizeModelTag(model);
        return true;
    }

    /// <summary>
    /// Normalizes a tagless Ollama model identifier (e.g. "qwen3") to explicit ":latest" ("qwen3:latest").
    /// </summary>
    public static string NormalizeModelTag(string model)
    {
        string trimmed = (model ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed)) return string.Empty;
        return trimmed.Contains(':', StringComparison.Ordinal) ? trimmed : $"{trimmed}:latest";
    }

    /// <summary>
    /// Enforces strictly approved IP-literal loopback endpoints for local Ollama ONLY:
    /// http://127.0.0.1:11434 or http://[::1]:11434.
    /// Rejects localhost hostname resolution, HTTPS, userinfo, query strings, fragments, non-root paths,
    /// non-11434 ports (including SysGuard's own port 5050), and external hosts.
    /// </summary>
    public static bool IsAllowedLocalEndpoint(string? endpointUrl, out Uri? parsedUri, out string error)
    {
        parsedUri = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(endpointUrl))
        {
            error = "AI endpoint URL is empty.";
            return false;
        }

        string trimmed = endpointUrl.Trim();
        if (trimmed.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) || trimmed.Contains('\\'))
        {
            error = "AI endpoint URL contains prohibited whitespace, control characters, or backslashes.";
            return false;
        }

        if (trimmed.Contains('?') || trimmed.Contains('#') || trimmed.Contains('@'))
        {
            error = "AI endpoint URL must not include userinfo, query strings, or fragments.";
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            error = "AI endpoint URL must be a valid absolute HTTP URI (http://127.0.0.1:11434 or http://[::1]:11434).";
            return false;
        }

        if (!uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            error = "AI endpoint URL must use HTTP strictly on local loopback (http://127.0.0.1:11434 or http://[::1]:11434).";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            error = "AI endpoint URL must not contain userinfo credentials.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            error = "AI endpoint URL must not contain query strings or fragments.";
            return false;
        }

        if (!string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal) && !string.IsNullOrEmpty(uri.AbsolutePath))
        {
            error = "AI endpoint URL must not include a custom path. Use http://127.0.0.1:11434 or http://[::1]:11434.";
            return false;
        }

        // Explicitly reject DNS hostnames including 'localhost' — IP literals only.
        if (uri.HostNameType != UriHostNameType.IPv4 && uri.HostNameType != UriHostNameType.IPv6)
        {
            error = "DNS hostnames (including 'localhost') and external hosts are blocked by SysGuard security policy. Use IP-literal loopback http://127.0.0.1:11434 or http://[::1]:11434.";
            return false;
        }

        // Verify canonical IP-literal loopback without octal/integer/mapped IP tricks
        string rawWithoutScheme = trimmed["http://".Length..];
        string rawAuthority = rawWithoutScheme.TrimEnd('/');
        bool isApprovedIpv4Literal =
            uri.HostNameType == UriHostNameType.IPv4 &&
            string.Equals(uri.Host, "127.0.0.1", StringComparison.Ordinal) &&
            rawAuthority.StartsWith("127.0.0.1:", StringComparison.Ordinal);

        bool isApprovedIpv6Literal =
            uri.HostNameType == UriHostNameType.IPv6 &&
            IPAddress.TryParse(uri.DnsSafeHost, out var ipv6) &&
            ipv6.Equals(IPAddress.IPv6Loopback) &&
            rawAuthority.StartsWith("[::1]:", StringComparison.Ordinal);

        if (!isApprovedIpv4Literal && !isApprovedIpv6Literal)
        {
            error = "Only exact IP-literal loopback addresses (127.0.0.1 or [::1]) are permitted for local Ollama inference.";
            return false;
        }

        if (uri.Port == SysGuardPort)
        {
            error = $"Self-SSRF blocked: SysGuard's own local API port ({SysGuardPort}) cannot be configured as an AI inference endpoint.";
            return false;
        }

        if (uri.IsDefaultPort || uri.Port != ApprovedOllamaPort)
        {
            error = $"Only the approved local Ollama port ({ApprovedOllamaPort}) is permitted. Use http://127.0.0.1:11434 or http://[::1]:11434.";
            return false;
        }

        string canonicalAuthority = isApprovedIpv4Literal
            ? $"127.0.0.1:{ApprovedOllamaPort}"
            : $"[::1]:{ApprovedOllamaPort}";
        parsedUri = new Uri($"http://{canonicalAuthority}/", UriKind.Absolute);
        return true;
    }

    private static bool IsRedirectStatusCode(HttpStatusCode statusCode)
    {
        int code = (int)statusCode;
        return code >= 300 && code <= 399;
    }

    public async Task<AiProviderHealth> CheckHealthAsync(
        string endpointUrl,
        string configuredModel,
        int timeoutSeconds,
        CancellationToken cancellationToken = default)
    {
        if (!IsAllowedLocalEndpoint(endpointUrl, out var baseUri, out string endpointErr) || baseUri == null)
        {
            return new AiProviderHealth(
                Available: false,
                ProviderName: ProviderName,
                EndpointUrl: endpointUrl,
                ConfiguredModel: configuredModel,
                ConfiguredModelInstalled: false,
                AvailableModels: new List<string>(),
                ErrorCode: "ENDPOINT_BLOCKED",
                Message: endpointErr);
        }

        if (!IsValidModelName(configuredModel, out string normalizedConfiguredModel, out string modelErr))
        {
            return new AiProviderHealth(
                Available: false,
                ProviderName: ProviderName,
                EndpointUrl: endpointUrl,
                ConfiguredModel: configuredModel,
                ConfiguredModelInstalled: false,
                AvailableModels: new List<string>(),
                ErrorCode: "INVALID_MODEL_NAME",
                Message: modelErr);
        }

        int probeTimeout = Math.Clamp(timeoutSeconds, 2, 10);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(probeTimeout));

        var (http, shouldDispose) = AcquireClient();
        try
        {
            var tagsUri = new Uri(baseUri, "/api/tags");
            using var res = await http.GetAsync(tagsUri, HttpCompletionOption.ResponseHeadersRead, cts.Token);

            if (IsRedirectStatusCode(res.StatusCode))
            {
                return new AiProviderHealth(
                    Available: false,
                    ProviderName: ProviderName,
                    EndpointUrl: endpointUrl,
                    ConfiguredModel: configuredModel,
                    ConfiguredModelInstalled: false,
                    AvailableModels: new List<string>(),
                    ErrorCode: "REDIRECT_BLOCKED",
                    Message: $"HTTP redirect (HTTP {(int)res.StatusCode}) from local AI endpoint was blocked by SysGuard security policy.",
                    EndpointReachable: false,
                    InferenceHealthCheckPassed: false);
            }

            if (!res.IsSuccessStatusCode)
            {
                return new AiProviderHealth(
                    Available: false,
                    ProviderName: ProviderName,
                    EndpointUrl: endpointUrl,
                    ConfiguredModel: configuredModel,
                    ConfiguredModelInstalled: false,
                    AvailableModels: new List<string>(),
                    ErrorCode: "OLLAMA_HTTP_ERROR",
                    Message: $"Ollama responded with HTTP {(int)res.StatusCode}.");
            }

            string json = await ReadBoundedContentAsync(res.Content, MaxRawHttpEnvelopeBytes, cts.Token);
            var models = new List<string>();
            using (var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 }))
            {
                if (doc.RootElement.TryGetProperty("models", out var modelsEl) && modelsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var m in modelsEl.EnumerateArray())
                    {
                        if (m.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String)
                        {
                            string? name = nameEl.GetString();
                            if (!string.IsNullOrWhiteSpace(name)) models.Add(name.Trim());
                        }
                    }
                }
            }

            // Exact normalized tag comparison ONLY (no prefix matching: "qwen3" -> "qwen3:latest")
            bool modelInstalled = models.Any(m =>
                string.Equals(NormalizeModelTag(m), normalizedConfiguredModel, StringComparison.OrdinalIgnoreCase));

            if (!modelInstalled)
            {
                return new AiProviderHealth(
                    Available: false,
                    ProviderName: ProviderName,
                    EndpointUrl: endpointUrl,
                    ConfiguredModel: configuredModel,
                    ConfiguredModelInstalled: false,
                    AvailableModels: models,
                    ErrorCode: "OFFLINE",
                    Message: $"Ollama is reachable on {baseUri.Authority}, but configured model '{configuredModel}' (exact tag '{normalizedConfiguredModel}') is not installed locally (run: ollama pull {configuredModel}).",
                    EndpointReachable: true,
                    InferenceHealthCheckPassed: false);
            }

            // Step 3: Verify configured model can complete a strict {"ok":true} local inference health check (cached 5m, epoch-guarded)
            string cacheKey = BuildCacheKey(baseUri, normalizedConfiguredModel);
            bool inferenceHealthy;
            long probeEpoch;
            lock (_cacheLock)
            {
                probeEpoch = _cacheEpoch;
                inferenceHealthy =
                    _verifiedInferenceCache.TryGetValue(cacheKey, out var entry) &&
                    entry.ExpiresAtUtc > DateTime.UtcNow &&
                    entry.Epoch == probeEpoch;
            }

            if (!inferenceHealthy)
            {
                var healthProbe = await RunInferenceHealthCheckAsync(
                    http,
                    baseUri,
                    normalizedConfiguredModel,
                    Math.Clamp(timeoutSeconds, 5, 30),
                    cancellationToken);

                if (!healthProbe.Passed)
                {
                    InvalidateHealthCacheForFailure(cacheKey);
                    return new AiProviderHealth(
                        Available: false,
                        ProviderName: ProviderName,
                        EndpointUrl: endpointUrl,
                        ConfiguredModel: configuredModel,
                        ConfiguredModelInstalled: true,
                        AvailableModels: models,
                        ErrorCode: healthProbe.ErrorCode ?? "OFFLINE",
                        Message: $"Model '{configuredModel}' exists in Ollama, but failed inference health check: {healthProbe.Message}",
                        EndpointReachable: true,
                        InferenceHealthCheckPassed: false);
                }

                lock (_cacheLock)
                {
                    // Only populate cache if no concurrent failure invalidated the epoch while this probe was in flight.
                    if (_cacheEpoch == probeEpoch)
                    {
                        _verifiedInferenceCache[cacheKey] = (DateTime.UtcNow.Add(HealthCacheTtl), probeEpoch);
                    }
                }
                inferenceHealthy = true;
            }

            return new AiProviderHealth(
                Available: true,
                ProviderName: ProviderName,
                EndpointUrl: endpointUrl,
                ConfiguredModel: configuredModel,
                ConfiguredModelInstalled: true,
                AvailableModels: models,
                ErrorCode: null,
                Message: $"Ollama online on {baseUri.Authority} with model '{configuredModel}' verified via inference health check.",
                EndpointReachable: true,
                InferenceHealthCheckPassed: inferenceHealthy);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new AiProviderHealth(
                Available: false,
                ProviderName: ProviderName,
                EndpointUrl: endpointUrl,
                ConfiguredModel: configuredModel,
                ConfiguredModelInstalled: false,
                AvailableModels: new List<string>(),
                ErrorCode: "MODEL_TIMEOUT",
                Message: $"Local Ollama health check timed out after {probeTimeout}s.",
                EndpointReachable: false,
                InferenceHealthCheckPassed: false);
        }
        catch (Exception ex) when (ex is HttpRequestException || ex is JsonException || ex is InvalidOperationException)
        {
            return new AiProviderHealth(
                Available: false,
                ProviderName: ProviderName,
                EndpointUrl: endpointUrl,
                ConfiguredModel: configuredModel,
                ConfiguredModelInstalled: false,
                AvailableModels: new List<string>(),
                ErrorCode: "OFFLINE",
                Message: $"Local Ollama server is not reachable or returned a malformed response at {baseUri.Authority}. Deterministic EDR detection remains fully operational.",
                EndpointReachable: false,
                InferenceHealthCheckPassed: false);
        }
        finally
        {
            if (shouldDispose) http.Dispose();
        }
    }

    private static async Task<(bool Passed, string? ErrorCode, string Message)> RunInferenceHealthCheckAsync(
        HttpClient http,
        Uri baseUri,
        string model,
        int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

        var probePayload = new Dictionary<string, object>
        {
            ["model"] = model,
            ["stream"] = false,
            ["format"] = AiResponseValidator.HealthCheckJsonSchema,
            ["think"] = false,
            ["options"] = new Dictionary<string, object>
            {
                ["temperature"] = 0.0,
                ["num_predict"] = 16
            },
            ["messages"] = new[]
            {
                new Dictionary<string, string> { ["role"] = "user", ["content"] = "Reply strictly with JSON {\"ok\":true}" }
            }
        };

        try
        {
            var chatUri = new Uri(baseUri, "/api/chat");
            using var content = new StringContent(JsonSerializer.Serialize(probePayload), Encoding.UTF8, "application/json");
            using var res = await http.PostAsync(chatUri, content, cts.Token);

            if (IsRedirectStatusCode(res.StatusCode))
            {
                return (false, "REDIRECT_BLOCKED", $"HTTP redirect (HTTP {(int)res.StatusCode}) blocked during inference health check.");
            }

            if (!res.IsSuccessStatusCode)
            {
                return (false, "OFFLINE", $"HTTP {(int)res.StatusCode} during inference health check.");
            }

            string body = await ReadBoundedContentAsync(res.Content, MaxRawHttpEnvelopeBytes, cts.Token);
            using var envelope = JsonDocument.Parse(body, new JsonDocumentOptions
            {
                MaxDepth = 16,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });

            if (envelope.RootElement.ValueKind != JsonValueKind.Object ||
                !envelope.RootElement.TryGetProperty("message", out var msgEl) ||
                msgEl.ValueKind != JsonValueKind.Object ||
                !msgEl.TryGetProperty("content", out var contentEl) ||
                contentEl.ValueKind != JsonValueKind.String)
            {
                return (false, "OFFLINE", "Malformed Ollama response envelope during inference health check.");
            }

            string? rawContent = contentEl.GetString();
            if (string.IsNullOrWhiteSpace(rawContent))
            {
                return (false, "OFFLINE", "Empty response during inference health check.");
            }

            // Strictly validate raw message.content as exact JSON {"ok":true} WITHOUT stripping <think> or fences.
            return ValidateHealthCheckContent(rawContent);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (false, "MODEL_TIMEOUT", $"Inference health check timed out after {timeoutSeconds}s.");
        }
        catch (Exception ex) when (ex is HttpRequestException || ex is JsonException || ex is InvalidOperationException)
        {
            return (false, "OFFLINE", $"Inference health check failed: {TruncateError(ex.Message)}");
        }
    }

    /// <summary>
    /// Strictly validates Step 3 inference health check content:
    /// must be valid raw JSON matching {"ok":true} with boolean true and no unexpected properties or reasoning tags.
    /// </summary>
    public static (bool Passed, string? ErrorCode, string Message) ValidateHealthCheckContent(string rawContent)
    {
        if (string.IsNullOrWhiteSpace(rawContent))
        {
            return (false, "OFFLINE", "Empty health-check content.");
        }

        string trimmed = rawContent.Trim();
        if (trimmed.Contains("<think>", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("</think>", StringComparison.OrdinalIgnoreCase))
        {
            return (false, "INVALID_HEALTH_RESPONSE", "Health check output contained unexpected reasoning tags instead of strict JSON {\"ok\":true}.");
        }

        try
        {
            using var doc = JsonDocument.Parse(trimmed, new JsonDocumentOptions
            {
                MaxDepth = 8,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });

            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, "INVALID_HEALTH_RESPONSE", "Health check JSON root must be an object.");
            }

            int propCount = 0;
            bool hasOkTrue = false;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                propCount++;
                if (!string.Equals(prop.Name, "ok", StringComparison.Ordinal))
                {
                    return (false, "INVALID_HEALTH_RESPONSE", $"Unexpected property '{prop.Name}' in health check response.");
                }
                if (prop.Value.ValueKind != JsonValueKind.True)
                {
                    return (false, "INVALID_HEALTH_RESPONSE", "Health check field 'ok' must be boolean true.");
                }
                hasOkTrue = true;
            }

            if (propCount != 1 || !hasOkTrue)
            {
                return (false, "INVALID_HEALTH_RESPONSE", "Health check JSON must match exact structure {\"ok\":true}.");
            }

            return (true, null, "Inference health check passed.");
        }
        catch (JsonException)
        {
            return (false, "INVALID_HEALTH_RESPONSE", "Health check response was not valid JSON.");
        }
    }

    public async Task<AiProviderResponse> GenerateStructuredJsonAsync(
        AiProviderRequest request,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();

        if (!IsAllowedLocalEndpoint(request.EndpointUrl, out var baseUri, out string endpointErr) || baseUri == null)
        {
            return new AiProviderResponse(
                Success: false,
                RawContent: null,
                ErrorCode: "ENDPOINT_BLOCKED",
                ErrorMessage: endpointErr,
                LatencyMs: sw.ElapsedMilliseconds,
                ProviderName: ProviderName,
                ModelUsed: request.Model);
        }

        if (!IsValidModelName(request.Model, out string normalizedModel, out string modelErr))
        {
            return new AiProviderResponse(
                Success: false,
                RawContent: null,
                ErrorCode: "INVALID_MODEL_NAME",
                ErrorMessage: modelErr,
                LatencyMs: sw.ElapsedMilliseconds,
                ProviderName: ProviderName,
                ModelUsed: request.Model);
        }

        string cacheKey = BuildCacheKey(baseUri, normalizedModel);
        int safeTimeout = Math.Clamp(request.TimeoutSeconds, 5, 120);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(safeTimeout));

        var payload = new Dictionary<string, object?>
        {
            ["model"] = normalizedModel,
            ["stream"] = false,
            ["options"] = new Dictionary<string, object>
            {
                ["temperature"] = Math.Clamp(request.Temperature, 0.0, 1.0),
                ["num_ctx"] = 4096,
                ["num_predict"] = Math.Clamp(request.MaxOutputTokens, 128, 4096)
            },
            ["messages"] = new[]
            {
                new Dictionary<string, string> { ["role"] = "system", ["content"] = request.SystemPrompt },
                new Dictionary<string, string> { ["role"] = "user", ["content"] = request.UserPrompt }
            }
        };

        if (request.ExpectJsonObject)
        {
            // Send authoritative JSON Schema object (never loose format: "json") and keep think=false
            payload["format"] = request.JsonSchema ?? AiResponseValidator.AnalysisJsonSchema;
            payload["think"] = false;
        }

        var (http, shouldDispose) = AcquireClient();
        try
        {
            var chatUri = new Uri(baseUri, "/api/chat");
            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var res = await http.PostAsync(chatUri, content, cts.Token);

            if (IsRedirectStatusCode(res.StatusCode))
            {
                InvalidateHealthCacheForFailure(cacheKey);
                return new AiProviderResponse(
                    Success: false,
                    RawContent: null,
                    ErrorCode: "REDIRECT_BLOCKED",
                    ErrorMessage: $"HTTP redirect (HTTP {(int)res.StatusCode}) from local AI endpoint was blocked by SysGuard security policy.",
                    LatencyMs: sw.ElapsedMilliseconds,
                    ProviderName: ProviderName,
                    ModelUsed: request.Model);
            }

            string body = await ReadBoundedContentAsync(res.Content, MaxRawHttpEnvelopeBytes, cts.Token);

            if (!res.IsSuccessStatusCode)
            {
                InvalidateHealthCacheForFailure(cacheKey);
                return new AiProviderResponse(
                    Success: false,
                    RawContent: null,
                    ErrorCode: "OLLAMA_HTTP_ERROR",
                    ErrorMessage: $"Ollama returned HTTP {(int)res.StatusCode}: {TruncateError(body)}",
                    LatencyMs: sw.ElapsedMilliseconds,
                    ProviderName: ProviderName,
                    ModelUsed: request.Model);
            }

            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions
            {
                MaxDepth = 24,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });

            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                InvalidateHealthCacheForFailure(cacheKey);
                return new AiProviderResponse(
                    Success: false,
                    RawContent: null,
                    ErrorCode: "INVALID_MODEL_JSON",
                    ErrorMessage: "Ollama response envelope must be a JSON object.",
                    LatencyMs: sw.ElapsedMilliseconds,
                    ProviderName: ProviderName,
                    ModelUsed: request.Model);
            }

            string? messageContent = null;
            if (doc.RootElement.TryGetProperty("message", out var msgEl) &&
                msgEl.ValueKind == JsonValueKind.Object &&
                msgEl.TryGetProperty("content", out var contentEl) &&
                contentEl.ValueKind == JsonValueKind.String)
            {
                messageContent = contentEl.GetString();
            }

            if (string.IsNullOrWhiteSpace(messageContent))
            {
                InvalidateHealthCacheForFailure(cacheKey);
                return new AiProviderResponse(
                    Success: false,
                    RawContent: null,
                    ErrorCode: "INVALID_MODEL_JSON",
                    ErrorMessage: "Ollama returned an empty or malformed message.content payload.",
                    LatencyMs: sw.ElapsedMilliseconds,
                    ProviderName: ProviderName,
                    ModelUsed: request.Model);
            }

            return new AiProviderResponse(
                Success: true,
                RawContent: messageContent,
                ErrorCode: null,
                ErrorMessage: null,
                LatencyMs: sw.ElapsedMilliseconds,
                ProviderName: ProviderName,
                ModelUsed: request.Model);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Timeout / provider-side cancellation invalidates cached health; unrelated caller cancellation does not.
            InvalidateHealthCacheForFailure(cacheKey);
            return new AiProviderResponse(
                Success: false,
                RawContent: null,
                ErrorCode: "MODEL_TIMEOUT",
                ErrorMessage: $"Local model inference timed out after {safeTimeout}s.",
                LatencyMs: sw.ElapsedMilliseconds,
                ProviderName: ProviderName,
                ModelUsed: request.Model);
        }
        catch (HttpRequestException)
        {
            InvalidateHealthCacheForFailure(cacheKey);
            return new AiProviderResponse(
                Success: false,
                RawContent: null,
                ErrorCode: "OLLAMA_UNAVAILABLE",
                ErrorMessage: $"Local Ollama server is unavailable at {baseUri.Authority}. Deterministic EDR detection continues normally.",
                LatencyMs: sw.ElapsedMilliseconds,
                ProviderName: ProviderName,
                ModelUsed: request.Model);
        }
        catch (Exception ex) when (ex is JsonException || ex is InvalidOperationException)
        {
            InvalidateHealthCacheForFailure(cacheKey);
            return new AiProviderResponse(
                Success: false,
                RawContent: null,
                ErrorCode: "INVALID_MODEL_JSON",
                ErrorMessage: $"Ollama returned malformed or oversized response envelope: {TruncateError(ex.Message)}",
                LatencyMs: sw.ElapsedMilliseconds,
                ProviderName: ProviderName,
                ModelUsed: request.Model);
        }
        finally
        {
            if (shouldDispose) http.Dispose();
        }
    }

    private static async Task<string> ReadBoundedContentAsync(HttpContent content, int maxBytes, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength.HasValue && content.Headers.ContentLength.Value > maxBytes)
        {
            throw new InvalidOperationException($"Response payload exceeded maximum allowed size of {maxBytes} bytes.");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        using var ms = new MemoryStream();
        byte[] buffer = new byte[8192];
        int totalRead = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)) > 0)
        {
            totalRead += read;
            if (totalRead > maxBytes)
            {
                throw new InvalidOperationException($"Response payload exceeded maximum allowed size of {maxBytes} bytes.");
            }
            ms.Write(buffer, 0, read);
        }

        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static string TruncateError(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "No error details.";
        string trimmed = text.Trim();
        return trimmed.Length <= 200 ? trimmed : trimmed[..200] + "...";
    }
}
