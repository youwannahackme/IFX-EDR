using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using NAudio.CoreAudioApi;
using NAudio.Wave;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Data;
using SysGuard.Backend.Services.Native.Linux;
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
    /// Records ambient microphone input (Windows WASAPI or Linux PipeWire/PulseAudio/ALSA).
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
                byte[]? wavBytes = null;
                if (OperatingSystem.IsWindows())
                {
                    (audioStatus, wavBytes, captureIndicatorActive) = await RecordAudioWindowsAsync(incidentId, durationSeconds, consentCts.Token);
                }
                else if (OperatingSystem.IsLinux())
                {
                    (audioStatus, wavBytes, captureIndicatorActive) = await RecordAudioLinuxAsync(incidentId, durationSeconds, consentCts.Token);
                }
                else
                {
                    audioStatus = "Unsupported_OS";
                }

                if (wavBytes != null)
                {
                    try
                    {
                        if (!consentCts.IsCancellationRequested && wavBytes.Length > 100)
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

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private async Task<(string Status, byte[]? WavBytes, bool IndicatorActive)> RecordAudioWindowsAsync(
        string incidentId,
        int durationSeconds,
        CancellationToken consentToken)
    {
        bool indicatorActive = false;
        MMDevice? micDevice = null;
        try
        {
            using var enumerator = new MMDeviceEnumerator();
            micDevice = enumerator.GetDefaultAudioEndpoint(DataFlow.Capture, Role.Console);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[AudioVault] No physical microphone endpoint available: {ex.Message}");
            return ("No_Microphone_Hardware", null, false);
        }

        try
        {
            indicatorActive = true;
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

#pragma warning disable CS0618
            using var capture = new WasapiCapture(micDevice);
#pragma warning restore CS0618
            using var memStream = new MemoryStream();
            using var writer = new WaveFileWriter(memStream, capture.WaveFormat);
            var stoppedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var writeLock = new object();
            bool isStopping = false;

            capture.DataAvailable += (s, e) =>
            {
                lock (writeLock)
                {
                    if (isStopping || consentToken.IsCancellationRequested || e.BytesRecorded <= 0) return;
                    try
                    {
                        writer.Write(e.Buffer, 0, e.BytesRecorded);
                    }
                    catch { }
                }
            };

            capture.RecordingStopped += (s, e) => stoppedTcs.TrySetResult(true);

            capture.StartRecording();
            string status = "Failed";
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(durationSeconds), consentToken);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine($"[AudioVault] Consent withdrawn mid-recording for incident {incidentId}; discarding audio buffer.");
                status = "Disabled";
            }

            lock (writeLock)
            {
                isStopping = true;
            }
            capture.StopRecording();
            await Task.WhenAny(stoppedTcs.Task, Task.Delay(2000));

            if (!consentToken.IsCancellationRequested)
            {
                lock (writeLock)
                {
                    writer.Flush();
                }
                return ("Captured", memStream.ToArray(), indicatorActive);
            }

            return (status, null, indicatorActive);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[AudioVault] WASAPI capture failed: {ex.Message}");
            return ("Capture_Failed", null, indicatorActive);
        }
        finally
        {
            micDevice.Dispose();
        }
    }

    /// <summary>
    /// Linux in-memory WAV microphone capture via PipeWire (`pw-record`), PulseAudio (`parecord`),
    /// or ALSA (`arecord`) streaming directly to stdout (zero plaintext disk writes).
    /// Supports immediate cancellation when operator revokes consent mid-recording.
    /// </summary>
    private async Task<(string Status, byte[]? WavBytes, bool IndicatorActive)> RecordAudioLinuxAsync(
        string incidentId,
        int durationSeconds,
        CancellationToken consentToken)
    {
        string? tool = null;
        string[] args = Array.Empty<string>();

        string? arecord = LinuxNetworkApi.FindExecutable("arecord", "/usr/bin/arecord", "/bin/arecord");
        string? parecord = LinuxNetworkApi.FindExecutable("parecord", "/usr/bin/parecord", "/bin/parecord");
        string? pwRecord = LinuxNetworkApi.FindExecutable("pw-record", "/usr/bin/pw-record", "/bin/pw-record");

        if (pwRecord != null)
        {
            tool = pwRecord;
            args = ["--format=s16", "--rate=16000", "--channels=1", "-"];
        }
        else if (parecord != null)
        {
            tool = parecord;
            args = ["--file-format=wav", "--format=s16le", "--rate=16000", "--channels=1", "-"];
        }
        else if (arecord != null)
        {
            tool = arecord;
            args = ["-q", "-f", "S16_LE", "-r", "16000", "-c", "1", "-t", "wav", "-d", durationSeconds.ToString(), "-"];
        }

        if (tool == null)
        {
            Console.WriteLine("[AudioVault] No Linux audio capture utility found (install pipewire, pulseaudio-utils, or alsa-utils).");
            return ("No_Microphone_Hardware", null, false);
        }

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

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = tool,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (string a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc == null) return ("Capture_Failed", null, true);

            using var ms = new MemoryStream();
            var readTask = proc.StandardOutput.BaseStream.CopyToAsync(ms);
            var errTask = proc.StandardError.ReadToEndAsync();

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(durationSeconds), consentToken);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                Console.WriteLine($"[AudioVault] Consent withdrawn mid-recording for incident {incidentId}; discarding audio buffer.");
                return ("Disabled", null, true);
            }

            if (!proc.HasExited)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
            }

            await Task.WhenAny(readTask, Task.Delay(1500));
            _ = await Task.WhenAny(errTask, Task.Delay(500));

            byte[] raw = ms.ToArray();
            if (raw.Length <= 44) return ("No_Microphone_Hardware", null, true);

            // Ensure RIFF/WAV header is valid if pw-record streamed raw PCM
            byte[] wavData = raw.Length >= 4 && raw[0] == (byte)'R' && raw[1] == (byte)'I' && raw[2] == (byte)'F' && raw[3] == (byte)'F'
                ? raw
                : WrapPcmAsWav(raw, sampleRate: 16000, channels: 1, bitsPerSample: 16);

            return ("Captured", wavData, true);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[AudioVault] Linux audio capture failed: {ex.Message}");
            return ("Capture_Failed", null, true);
        }
    }

    public static byte[] WrapPcmAsWav(byte[] pcmBytes, int sampleRate, short channels, short bitsPerSample)
    {
        using var ms = new MemoryStream(44 + pcmBytes.Length);
        using var bw = new BinaryWriter(ms);
        int byteRate = sampleRate * channels * (bitsPerSample / 8);
        short blockAlign = (short)(channels * (bitsPerSample / 8));

        bw.Write("RIFF"u8);
        bw.Write(36 + pcmBytes.Length);
        bw.Write("WAVE"u8);
        bw.Write("fmt "u8);
        bw.Write(16);
        bw.Write((short)1); // PCM
        bw.Write(channels);
        bw.Write(sampleRate);
        bw.Write(byteRate);
        bw.Write(blockAlign);
        bw.Write(bitsPerSample);
        bw.Write("data"u8);
        bw.Write(pcmBytes.Length);
        bw.Write(pcmBytes);
        bw.Flush();
        return ms.ToArray();
    }
}
