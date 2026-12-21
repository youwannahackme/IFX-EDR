using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using NAudio.CoreAudioApi;
using NAudio.Wave;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Data;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Forensics;

public class AudioRecordingService
{
    public const string DocumentedPurpose = "Strictly local ambient microphone evidence for unauthorized elevated execution (never transmitted externally).";

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TelemetryWebSocketHub _wsHub;
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _activeRecordings = new();

    public AudioRecordingService(IServiceScopeFactory scopeFactory, TelemetryWebSocketHub wsHub)
    {
        _scopeFactory = scopeFactory;
        _wsHub = wsHub;
    }

    public int ActiveRecordingCount => _activeRecordings.Count;

    /// <summary>
    /// Immediately cancels any in-progress microphone recordings when operator consent is withdrawn.
    /// </summary>
    public int RevokeActiveRecordings()
    {
        int revoked = 0;
        foreach (var kvp in _activeRecordings)
        {
            if (_activeRecordings.TryRemove(kvp.Key, out var cts))
            {
                try
                {
                    cts.Cancel();
                    revoked++;
                }
                catch { }
            }
        }
        return revoked;
    }

    /// <summary>
    /// Records ambient microphone input using Windows CoreAudio WASAPI Capture endpoint (DataFlow.Capture).
    /// Respects explicit user privacy consent (including live mid-recording consent withdrawal),
    /// broadcasts visible CAPTURE_STATUS indicators, encrypts WAV with AES-256-GCM strictly from memory
    /// (never writing plaintext audio to disk), and appends a signed ARTIFACT_BINDING chain entry.
    /// </summary>
    public void StartBackgroundRecording(string incidentId, string destinationWavPath, int durationSeconds)
    {
        Task.Run(async () =>
        {
            string audioStatus = "Failed";
            string? sha256Hash = null;
            bool captureIndicatorActive = false;

            // 1. Verify User Privacy Consent
            using (var scope = _scopeFactory.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
                var consentSetting = await db.Settings.FirstOrDefaultAsync(s => s.Key == "EnableAudioCapture");
                bool consentGranted = bool.TryParse(consentSetting?.Value, out bool granted) && granted;
                if (!consentGranted)
                {
                    Console.WriteLine("[AudioVault] Ambient audio recording skipped: explicit operator consent not granted in settings.");
                    var inc = await db.Incidents.FindAsync(incidentId);
                    if (inc != null)
                    {
                        inc.AudioStatus = "Disabled";
                        inc.AudioFilePath = string.Empty;
                        await db.SaveChangesAsync();
                    }
                    return;
                }
            }

            using var consentCts = new CancellationTokenSource();
            _activeRecordings[incidentId] = consentCts;

            try
            {
                // 2. Enumerate Microphone Capture Endpoint
                MMDevice? micDevice = null;
                try
                {
                    using var enumerator = new MMDeviceEnumerator();
                    micDevice = enumerator.GetDefaultAudioEndpoint(DataFlow.Capture, Role.Console);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[AudioVault] No physical microphone endpoint available: {ex.Message}");
                    audioStatus = "No_Microphone_Hardware";
                }

                if (micDevice != null)
                {
                    try
                    {
                        // Broadcast visible live recording indicator to operator UI
                        captureIndicatorActive = true;
                        await _wsHub.BroadcastAsync(new TelemetryMessage
                        {
                            Type = "CAPTURE_STATUS",
                            Timestamp = DateTime.UtcNow,
                            Payload = new
                            {
                                active = true,
                                sensor = "MICROPHONE",
                                incidentId,
                                purpose = DocumentedPurpose,
                                durationSeconds
                            }
                        });

                        using var capture = new WasapiCapture(micDevice);
                        using var memStream = new MemoryStream();
                        using var writer = new WaveFileWriter(memStream, capture.WaveFormat);
                        var stoppedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        var writeLock = new object();
                        bool isStopping = false;

                        capture.DataAvailable += (s, e) =>
                        {
                            lock (writeLock)
                            {
                                if (isStopping || consentCts.IsCancellationRequested || e.BytesRecorded <= 0) return;
                                try
                                {
                                    writer.Write(e.Buffer, 0, e.BytesRecorded);
                                }
                                catch { }
                            }
                        };

                        capture.RecordingStopped += (s, e) =>
                        {
                            stoppedTcs.TrySetResult(true);
                        };

                        capture.StartRecording();
                        try
                        {
                            await Task.Delay(TimeSpan.FromSeconds(durationSeconds), consentCts.Token);
                        }
                        catch (OperationCanceledException)
                        {
                            Console.WriteLine($"[AudioVault] Consent withdrawn mid-recording for incident {incidentId}; discarding audio buffer.");
                            audioStatus = "Disabled";
                        }

                        lock (writeLock)
                        {
                            isStopping = true;
                        }
                        capture.StopRecording();
                        await Task.WhenAny(stoppedTcs.Task, Task.Delay(2000));

                        if (!consentCts.IsCancellationRequested)
                        {
                            lock (writeLock)
                            {
                                writer.Flush();
                            }

                            byte[] wavBytes = memStream.ToArray();
                            try
                            {
                                if (wavBytes.Length > 100)
                                {
                                    sha256Hash = Convert.ToHexString(SHA256.HashData(wavBytes)).ToLowerInvariant();
                                    EvidenceEncryptionService.EncryptBytesToFile(wavBytes, destinationWavPath, incidentId, "audio");
                                    audioStatus = "Ready";
                                }
                            }
                            finally
                            {
                                Array.Clear(wavBytes, 0, wavBytes.Length);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"[AudioVault] WASAPI capture failed: {ex.Message}");
                        audioStatus = "Capture_Failed";
                    }
                    finally
                    {
                        micDevice.Dispose();
                    }
                }
            }
            finally
            {
                _activeRecordings.TryRemove(incidentId, out _);

                if (captureIndicatorActive)
                {
                    await _wsHub.BroadcastAsync(new TelemetryMessage
                    {
                        Type = "CAPTURE_STATUS",
                        Timestamp = DateTime.UtcNow,
                        Payload = new
                        {
                            active = false,
                            sensor = "MICROPHONE",
                            incidentId,
                            purpose = DocumentedPurpose
                        }
                    });
                }
            }

            // 3. Update SQLite Incident Record & Append Signed Artifact Binding (Never rewrites original incident HMAC)
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
                var incident = await db.Incidents.FindAsync(incidentId);
                if (incident != null)
                {
                    incident.AudioStatus = audioStatus;
                    incident.AudioDurationSeconds = durationSeconds;
                    incident.AudioFilePath = audioStatus == "Ready" ? destinationWavPath : string.Empty;
                    await db.SaveChangesAsync();

                    if (audioStatus == "Ready" && !string.IsNullOrEmpty(sha256Hash))
                    {
                        await VaultController.AppendArtifactBindingAsync(db, incident.Id, "audio", sha256Hash);

                        await _wsHub.BroadcastAsync(new TelemetryMessage
                        {
                            Type = "AUDIO_READY",
                            Timestamp = DateTime.UtcNow,
                            Payload = new
                            {
                                incidentId = incident.Id,
                                audioDurationSeconds = durationSeconds,
                                audioPlaybackUrl = $"/api/vault/{incident.Id}/audio",
                                status = incident.AudioStatus,
                                sha256 = sha256Hash
                            }
                        });
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[AudioVault] DB update error: {ex.Message}");
            }
        });
    }
}
