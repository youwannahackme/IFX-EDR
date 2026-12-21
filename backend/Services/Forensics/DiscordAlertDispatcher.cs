using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SysGuard.Backend.Controllers;

namespace SysGuard.Backend.Services.Forensics;

public class DiscordAlertDispatcher
{
    private readonly HttpClient _httpClient;

    public DiscordAlertDispatcher(HttpClient httpClient)
    {
        _httpClient = httpClient;
    }

    public class AlertMetadata
    {
        public string IncidentId { get; set; } = string.Empty;
        public string ProcessName { get; set; } = string.Empty;
        public int Pid { get; set; }
        public string ParentProcessName { get; set; } = string.Empty;
        public int ParentPid { get; set; }
        public string CommandLine { get; set; } = string.Empty;
        public string Sha256Hash { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
        public string LocalAudioPath { get; set; } = string.Empty;
    }

    /// <summary>
    /// Dispatches an immediate multipart alert to Discord Webhook ONLY when explicitly enabled
    /// (EnableDiscordAlerts == true) and a valid HTTPS Discord webhook URL is configured.
    /// Decrypts encrypted Vault images strictly in memory when attaching.
    /// STRICT POLICY: Audio is NEVER attached or transmitted externally.
    /// </summary>
    public async Task<(bool Success, string ErrorMessage)> SendAdminAlertAsync(
        string webhookUrl,
        AlertMetadata meta,
        string snapshotPngPath,
        string webcamJpgPath,
        bool enableDiscordAlerts = false,
        byte[]? overrideMediaKey = null)
    {
        if (!enableDiscordAlerts)
        {
            return (false, "Discord notifications disabled (opt-in required in Settings)");
        }

        if (string.IsNullOrWhiteSpace(webhookUrl))
        {
            return (false, "Discord Webhook URL is not configured");
        }

        if (!SettingsController.IsValidDiscordWebhookUrl(webhookUrl, out string urlErr))
        {
            return (false, urlErr);
        }

        try
        {
            using var formData = new MultipartFormDataContent();

            // 1. Snapshot attachment (decrypt in memory if encrypted at rest)
            bool hasSnapshot = !string.IsNullOrWhiteSpace(snapshotPngPath) && File.Exists(snapshotPngPath);
            if (hasSnapshot)
            {
                byte[] snapBytes = EvidenceEncryptionService.ReadArtifactPlaintextBytes(
                    snapshotPngPath,
                    meta.IncidentId,
                    "snapshot",
                    out _,
                    overrideMediaKey);
                var snapContent = new ByteArrayContent(snapBytes);
                snapContent.Headers.ContentType = new MediaTypeHeaderValue("image/png");
                formData.Add(snapContent, "files[0]", "snapshot.png");
            }

            // 2. Webcam attachment (decrypt in memory if encrypted at rest)
            bool hasWebcam = !string.IsNullOrWhiteSpace(webcamJpgPath) && File.Exists(webcamJpgPath);
            if (hasWebcam)
            {
                byte[] camBytes = EvidenceEncryptionService.ReadArtifactPlaintextBytes(
                    webcamJpgPath,
                    meta.IncidentId,
                    "webcam",
                    out _,
                    overrideMediaKey);
                var camContent = new ByteArrayContent(camBytes);
                camContent.Headers.ContentType = new MediaTypeHeaderValue("image/jpeg");
                formData.Add(camContent, "files[1]", "webcam.jpg");
            }

            // 3. Rich Discord Embed JSON
            var embedPayload = new
            {
                username = "IFX EDR Alert Sentinel",
                embeds = new[]
                {
                    new
                    {
                        title = $"⚠️ Admin Execution Detected: {meta.ProcessName}",
                        description = "An executable was launched with elevated Administrative privileges on the host.",
                        color = 16711680,
                        fields = new[]
                        {
                            new { name = "Process Name & PID", value = $"**{meta.ProcessName}** (`PID: {meta.Pid}`)", inline = true },
                            new { name = "Parent Process", value = $"{meta.ParentProcessName} (`PID: {meta.ParentPid}`)", inline = true },
                            new { name = "Timestamp", value = meta.Timestamp.ToString("yyyy-MM-dd HH:mm:ss 'UTC'"), inline = true },
                            new { name = "Command Line", value = string.IsNullOrWhiteSpace(meta.CommandLine) ? "*None / Hidden*" : $"`{meta.CommandLine}`", inline = false },
                            new { name = "SHA-256 Hash", value = string.IsNullOrWhiteSpace(meta.Sha256Hash) ? "*Unavailable*" : $"`{meta.Sha256Hash}`", inline = false },
                            new { name = "Local Audio Policy", value = "🎙️ Strictly Local Encrypted Vault Only (Never Transmitted Externally)", inline = false }
                        },
                        image = hasSnapshot ? new { url = "attachment://snapshot.png" } : null,
                        thumbnail = hasWebcam ? new { url = "attachment://webcam.jpg" } : null,
                        footer = new { text = $"IFX Host Security Agent • Node: {Environment.MachineName}" }
                    }
                }
            };

            string jsonPayload = JsonSerializer.Serialize(embedPayload);
            formData.Add(new StringContent(jsonPayload, Encoding.UTF8, "application/json"), "payload_json");

            var response = await _httpClient.PostAsync(webhookUrl, formData);
            if (response.IsSuccessStatusCode)
            {
                return (true, string.Empty);
            }

            string respText = await response.Content.ReadAsStringAsync();
            return (false, $"HTTP {(int)response.StatusCode}: {respText}");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}
