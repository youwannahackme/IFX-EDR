using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.WebSockets;

namespace SysGuard.Backend.Services.Background;

/// <summary>
/// Physical & Peripheral Security Service.
/// 1. Monitors Windows Privacy ConsentStore for unauthorized Webcam & Microphone access.
/// 2. Detects new HID keyboard insertions (BadUSB / Rubber Ducky hardware attacks).
/// 3. Inspects clipboard for private keys, API secrets, and seed phrases with auto-wipe defense.
/// </summary>
public class PeripheralSecurityService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TelemetryWebSocketHub _wsHub;

    private readonly HashSet<string> _knownKeyboards = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _activePrivacyDevices = new(StringComparer.OrdinalIgnoreCase);
    private string _lastClipboardHash = string.Empty;
    private CancellationTokenSource? _clipboardWipeCts;

    // Privacy-first: clipboard scanning requires explicit operator opt-in (disabled by default)
    public static volatile bool ClipboardMonitoringEnabled = false;

    public PeripheralSecurityService(IServiceScopeFactory scopeFactory, TelemetryWebSocketHub wsHub)
    {
        _scopeFactory = scopeFactory;
        _wsHub = wsHub;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Console.WriteLine("[PeripheralShield] Initializing Hardware, Privacy & BadUSB Watchers...");

        // 1. Snapshot baseline connected keyboards
        try
        {
            var initialKeyboards = Win32PeripheralApi.GetConnectedKeyboards();
            foreach (var kb in initialKeyboards)
            {
                _knownKeyboards.Add(kb);
            }
            Console.WriteLine($"[PeripheralShield] Baseline registered {_knownKeyboards.Count} physical keyboards.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PeripheralShield] Error establishing keyboard baseline: {ex.Message}");
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // A. Check Hardware Camera & Microphone Active Streams
                CheckCameraAndMicStreams();

                // B. Check for unauthorized new HID keyboard devices (BadUSB / Rubber Ducky)
                CheckForNewKeyboards();

                // C. Check Clipboard for Leaked Secrets & Auto-Wipe
                CheckClipboardSecrets();
            }
            catch { }

            await Task.Delay(1500, stoppingToken);
        }
    }

    private void CheckCameraAndMicStreams()
    {
        var activeDevices = Win32PeripheralApi.GetActivePrivacyDevices();
        var currentSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var dev in activeDevices)
        {
            string key = $"{dev.DeviceType}:{dev.ExecutablePath}";
            currentSet.Add(key);

            if (!_activePrivacyDevices.ContainsKey(key))
            {
                _activePrivacyDevices[key] = true;
                Console.WriteLine($"[PERIPHERAL ALERT] {dev.DeviceType.ToUpperInvariant()} in active use by: {dev.AppName} ({dev.ExecutablePath})");

                // Broadcast alert over WebSocket
                _ = _wsHub.BroadcastAsync(new TelemetryMessage
                {
                    Type = "PERIPHERAL_ALERT",
                    Timestamp = DateTime.UtcNow,
                    Payload = new
                    {
                        device = dev.DeviceType,
                        appName = dev.AppName,
                        executablePath = dev.ExecutablePath,
                        isPackaged = dev.IsPackaged,
                        status = "STREAM_ACTIVE",
                        timestamp = DateTime.UtcNow
                    }
                });

                // Persist audit record
                try
                {
                    using var scope = _scopeFactory.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
                    db.SecurityEvents.Add(new SecurityEventRecord
                    {
                        EventType = "DEVICE_PRIVACY_ACTIVE",
                        Severity = "Warning",
                        SourceModule = "PeripheralSecurityService",
                        DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                        {
                            dev.DeviceType,
                            dev.AppName,
                            dev.ExecutablePath,
                            dev.IsPackaged,
                            status = "Hardware stream opened"
                        }),
                        Timestamp = DateTime.UtcNow
                    });
                    db.SaveChanges();
                }
                catch { }
            }
        }

        // Clean up closed streams
        var toRemove = _activePrivacyDevices.Keys.Where(k => !currentSet.Contains(k)).ToList();
        foreach (var k in toRemove)
        {
            _activePrivacyDevices.Remove(k);
        }
    }

    private void CheckForNewKeyboards()
    {
        var currentKeyboards = Win32PeripheralApi.GetConnectedKeyboards();
        foreach (var kb in currentKeyboards)
        {
            if (!_knownKeyboards.Contains(kb))
            {
                _knownKeyboards.Add(kb);
                var analysis = Win32PeripheralApi.AnalyzeKeyboardDevice(kb);

                Console.WriteLine($"[PERIPHERAL] New HID keyboard detected: {analysis.VendorName} ({kb}) | Risk: {analysis.RiskLevel}");

                string alertType = analysis.IsSuspiciousMicrocontroller
                    ? "HEURISTIC_SUSPICIOUS_HID_KEYBOARD"
                    : (analysis.Confidence == "DualUseMicrocontroller"
                        ? "DEVELOPMENT_MICROCONTROLLER_ATTACHED"
                        : (analysis.Confidence == "CommercialBarcodeScanner"
                            ? "BARCODE_SCANNER_ATTACHED"
                            : "NEW_PERIPHERAL_ATTACHED"));

                string severity = analysis.IsSuspiciousMicrocontroller
                    ? "Warning"
                    : "Info";

                string recommendation = analysis.IsSuspiciousMicrocontroller
                    ? "Inspect newly attached USB HID device; heuristic indicator only — verify physical hardware."
                    : (analysis.Confidence == "DualUseMicrocontroller"
                        ? "Dual-use development board connected (Arduino/RP2040/Teensy). Legitimate developer hardware; passive monitoring active."
                        : (analysis.Confidence == "CommercialBarcodeScanner"
                            ? "Commercial USB barcode scanner recognized. High-speed HID bursts are expected during scanning."
                            : "Standard commercial peripheral recognized."));

                _ = _wsHub.BroadcastAsync(new TelemetryMessage
                {
                    Type = "BADUSB_ALERT",
                    Timestamp = DateTime.UtcNow,
                    Payload = new
                    {
                        deviceId = kb,
                        vendorName = analysis.VendorName,
                        isSuspicious = analysis.IsSuspiciousMicrocontroller,
                        alertType,
                        risk = analysis.RiskLevel,
                        confidence = analysis.Confidence,
                        details = analysis.Details,
                        recommendation,
                        timestamp = DateTime.UtcNow
                    }
                });

                try
                {
                    using var scope = _scopeFactory.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
                    db.SecurityEvents.Add(new SecurityEventRecord
                    {
                        EventType = alertType,
                        Severity = severity,
                        SourceModule = "PeripheralSecurityService",
                        DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                        {
                            deviceId = kb,
                            analysis.VendorName,
                            analysis.IsSuspiciousMicrocontroller,
                            analysis.RiskLevel,
                            analysis.Confidence,
                            analysis.Details,
                            timestamp = DateTime.UtcNow
                        }),
                        Timestamp = DateTime.UtcNow
                    });
                    db.SaveChanges();
                }
                catch { }
            }
        }
    }

    private void CheckClipboardSecrets()
    {
        if (!ClipboardMonitoringEnabled) return;

        string? clipText = Win32PeripheralApi.ReadClipboardText();
        if (string.IsNullOrEmpty(clipText)) return;

        string currentHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(clipText)));
        if (currentHash == _lastClipboardHash) return;
        _lastClipboardHash = currentHash;

        var analysis = Win32PeripheralApi.AnalyzeClipboardContent(clipText);
        if (analysis.ContainsSensitiveData)
        {
            Console.WriteLine($"[CLIPBOARD SHIELD] Sensitive secret detected on clipboard: {analysis.ThreatType}");

            // Cancel and dispose any prior scheduled wipe and schedule a 30s auto-wipe
            if (_clipboardWipeCts != null)
            {
                _clipboardWipeCts.Cancel();
                _clipboardWipeCts.Dispose();
            }
            _clipboardWipeCts = new CancellationTokenSource();
            var token = _clipboardWipeCts.Token;

            _ = _wsHub.BroadcastAsync(new TelemetryMessage
            {
                Type = "CLIPBOARD_ALERT",
                Timestamp = DateTime.UtcNow,
                Payload = new
                {
                    threatType = analysis.ThreatType,
                    snippet = analysis.MaskedSnippet,
                    autoWipeSeconds = 30,
                    timestamp = DateTime.UtcNow
                }
            });

            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(30000, token);
                    if (!token.IsCancellationRequested)
                    {
                        bool wiped = Win32PeripheralApi.ClearClipboard();
                        Console.WriteLine($"[CLIPBOARD SHIELD] Auto-wiped sensitive clipboard data: {wiped}");
                    }
                }
                catch { }
            }, token);
        }
    }
}
