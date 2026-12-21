namespace SysGuard.Backend.Services.Ai;

/// <summary>
/// Pluggable local LLM inference provider abstraction.
/// Enables replacing Ollama with llama.cpp, ONNX Runtime GenAI, or another local runtime
/// without modifying SysGuard's sanitization, validation, controllers, or detection engine.
/// </summary>
public interface IAiInferenceProvider
{
    string ProviderName { get; }

    Task<AiProviderHealth> CheckHealthAsync(
        string endpointUrl,
        string configuredModel,
        int timeoutSeconds,
        CancellationToken cancellationToken = default);

    Task<AiProviderResponse> GenerateStructuredJsonAsync(
        AiProviderRequest request,
        CancellationToken cancellationToken = default);
}
