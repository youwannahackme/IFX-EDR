using System;
using Xunit;
using SysGuard.Backend.Services.Native;

namespace SysGuard.Tests
{
    [Trait("Category", "Unit")]
    public class PeripheralSecurityTests
    {
        [Theory]
        [InlineData(@"HID\VID_046D&PID_C52B\5&2998348B&0&0000", "Logitech Inc.", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_045E&PID_0750\4&1A2B3C4D&0&0000", "Microsoft Corporation", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_1532&PID_0228\4&5E6F7A8B&0&0000", "Razer Inc.", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_1B1C&PID_1B20\3&9C8D7E6F&0&0000", "Corsair Memory", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_03F0&PID_034A\2&11223344&0&0000", "HP Inc.", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_413C&PID_2113\1&AABBCCDD&0&0000", "Dell Computer Corp.", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_17EF&PID_608D\1&AABBCCDD&0&0000", "Lenovo Group", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_05AC&PID_024F\1&AABBCCDD&0&0000", "Apple Inc.", "Low", "VerifiedCommercial")]
        [InlineData(@"HID\VID_1189&PID_0001\1&AABBCCDD&0&0000", "Acer Communications & Multimedia", "Low", "VerifiedCommercial")]
        public void AnalyzeKeyboardDevice_StandardVendorKeyboards_AreNotSuspicious(string deviceId, string expectedVendor, string expectedRisk, string expectedConfidence)
        {
            var analysis = Win32PeripheralApi.AnalyzeKeyboardDevice(deviceId);

            Assert.False(analysis.IsSuspiciousMicrocontroller);
            Assert.Equal(expectedVendor, analysis.VendorName);
            Assert.Equal(expectedRisk, analysis.RiskLevel);
            Assert.Equal(expectedConfidence, analysis.Confidence);
        }

        [Theory]
        [InlineData(@"HID\VID_2341&PID_8036\5&1234567&0&0000", "Arduino")]
        [InlineData(@"HID\VID_2E8A&PID_000A\4&7654321&0&0000", "Raspberry Pi")]
        [InlineData(@"HID\VID_16C0&PID_0478\6&3B3A670&0&0000", "Teensy")]
        public void AnalyzeKeyboardDevice_DevelopmentBoards_AreClassifiedAsDualUseInformational(string deviceId, string vendorContains)
        {
            var analysis = Win32PeripheralApi.AnalyzeKeyboardDevice(deviceId);

            // Development boards MUST NOT be flagged as confirmed critical threats
            Assert.False(analysis.IsSuspiciousMicrocontroller);
            Assert.Equal("Informational", analysis.RiskLevel);
            Assert.Equal("DualUseMicrocontroller", analysis.Confidence);
            Assert.Contains(vendorContains, analysis.VendorName);
            Assert.Contains("dual-use", analysis.Details, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void KeystrokeTimingHeuristics_SuperhumanBurst_DetectsRapidKeystrokeInjection()
        {
            Win32PeripheralApi.ResetKeystrokeHistory();
            DateTime baseTime = DateTime.UtcNow;

            // Simulate 20 rapid keystrokes arriving at 8ms intervals (superhuman hardware rate)
            Win32PeripheralApi.KeystrokeBurstAnalysis? result = null;
            for (int i = 0; i < 20; i++)
            {
                result = Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(i * 8.0));
            }

            Assert.NotNull(result);
            Assert.True(result.IsRapidInjectionDetected);
            Assert.Equal("Heuristic_Behavioral_Indicator", result.Confidence);
            Assert.Contains("not definitive proof", result.Details, StringComparison.OrdinalIgnoreCase);
            Assert.True(result.AverageIntervalMs < 18.0);
        }

        [Fact]
        public void KeystrokeTimingHeuristics_ManualHumanTyping_ClassifiedNormal()
        {
            Win32PeripheralApi.ResetKeystrokeHistory();
            DateTime baseTime = DateTime.UtcNow;

            // Simulate 20 normal keystrokes arriving at 110ms intervals (human typing ~100 wpm)
            Win32PeripheralApi.KeystrokeBurstAnalysis? result = null;
            for (int i = 0; i < 20; i++)
            {
                result = Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(i * 110.0));
            }

            Assert.NotNull(result);
            Assert.False(result.IsRapidInjectionDetected);
            Assert.Equal("Normal_Human_Typing", result.Confidence);
        }

        [Fact]
        public void KeystrokeTimingHeuristics_FastHumanTyping_ClassifiedNormal()
        {
            Win32PeripheralApi.ResetKeystrokeHistory();
            DateTime baseTime = DateTime.UtcNow;

            // Simulate world-record speed human typist (200+ WPM, ~55ms average interval across 20 keys)
            Win32PeripheralApi.KeystrokeBurstAnalysis? result = null;
            for (int i = 0; i < 20; i++)
            {
                result = Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(i * 55.0));
            }

            Assert.NotNull(result);
            Assert.False(result.IsRapidInjectionDetected);
            Assert.Equal("Normal_Human_Typing", result.Confidence);
        }

        [Fact]
        public void KeystrokeTimingHeuristics_ShortBurstUnder15Keystrokes_DoesNotTriggerAlert()
        {
            Win32PeripheralApi.ResetKeystrokeHistory();
            DateTime baseTime = DateTime.UtcNow;

            // Simulate 10 rapid keystrokes (e.g. quick key rollover/chording) at 10ms intervals
            // Must not trigger alert because sample size < 15 threshold
            Win32PeripheralApi.KeystrokeBurstAnalysis? result = null;
            for (int i = 0; i < 10; i++)
            {
                result = Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(i * 10.0));
            }

            Assert.NotNull(result);
            Assert.False(result.IsRapidInjectionDetected);
        }

        [Fact]
        public void KeystrokeTimingHeuristics_AdversarialEvasionJitter_DemonstratesFalseNegativeBoundary()
        {
            Win32PeripheralApi.ResetKeystrokeHistory();
            DateTime baseTime = DateTime.UtcNow;

            // Adversarial test: Attacker configures DuckyScript with DELAY 35 (35ms interval)
            // Even though automated, it evades the 18ms threshold — documenting true heuristic boundary
            Win32PeripheralApi.KeystrokeBurstAnalysis? result = null;
            for (int i = 0; i < 20; i++)
            {
                result = Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(i * 35.0));
            }

            Assert.NotNull(result);
            Assert.False(result.IsRapidInjectionDetected); // Correctly exhibits expected evasion limitation
        }

        [Theory]
        [InlineData(@"HID\VID_05E0&PID_1200\3&AABBCCDD&0&0000", "Zebra Technologies / Symbol Technologies")]
        [InlineData(@"HID\VID_0C2E&PID_0200\4&11223344&0&0000", "Honeywell Scanning & Mobility (Metrologic)")]
        [InlineData(@"HID\VID_05F9&PID_4204\2&55667788&0&0000", "Datalogic Scanning Inc.")]
        public void AnalyzeKeyboardDevice_CommercialBarcodeScanners_ClassifiedCorrectly(string deviceId, string vendorContains)
        {
            var analysis = Win32PeripheralApi.AnalyzeKeyboardDevice(deviceId);

            Assert.False(analysis.IsSuspiciousMicrocontroller);
            Assert.Equal("Low", analysis.RiskLevel);
            Assert.Equal("CommercialBarcodeScanner", analysis.Confidence);
            Assert.Contains(vendorContains, analysis.VendorName);
            Assert.Contains("barcode", analysis.Details, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void KeystrokeTimingHeuristics_BarcodeScannerRapidInput_LabeledAsHeuristicNotDefinitiveMalware()
        {
            Win32PeripheralApi.ResetKeystrokeHistory();
            DateTime baseTime = DateTime.UtcNow;

            // Commercial USB barcode scanner emits 18 digits at ~9ms intervals
            Win32PeripheralApi.KeystrokeBurstAnalysis? burst = null;
            for (int i = 0; i < 18; i++)
            {
                burst = Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(i * 9.0));
            }

            // Device descriptor identifies Zebra barcode scanner
            var device = Win32PeripheralApi.AnalyzeKeyboardDevice(@"HID\VID_05E0&PID_1200\3&AABBCCDD&0&0000");

            Assert.NotNull(burst);
            Assert.True(burst.IsRapidInjectionDetected);
            Assert.Equal("Heuristic_Behavioral_Indicator", burst.Confidence);
            Assert.Contains("barcode scanner", burst.Details, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("not definitive proof", burst.Details, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("CommercialBarcodeScanner", device.Confidence);
        }
    }
}
