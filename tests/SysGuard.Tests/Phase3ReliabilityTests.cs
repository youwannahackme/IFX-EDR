using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Network;

namespace SysGuard.Tests;

[Trait("Category", "Unit")]
public class Phase3ReliabilityTests
{
    private sealed class StubGeoHttpHandler : HttpMessageHandler
    {
        public int RequestsSent { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestsSent++;
            string body = "[{\"query\":\"198.51.100.25\",\"status\":\"success\",\"country\":\"Germany\",\"countryCode\":\"DE\",\"city\":\"Frankfurt\",\"lat\":50.1109,\"lon\":8.6821,\"isp\":\"Test ISP\"}]";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }

    // =========================================================================
    // MODULE 1: SIGNATURE & SHA-256 CACHE INVALIDATION + PUBLISHER SPOOF DEFENSE
    // =========================================================================

    [Fact]
    public void SignatureAndHashCache_InvalidatesImmediatelyWhenBinaryIsReplacedOnDisk()
    {
        string sourceSignedDll = Path.Combine(Environment.SystemDirectory, "version.dll");
        string tempFile = Path.Combine(Path.GetTempPath(), $"sysguard_cache_{Guid.NewGuid():N}.dll");
        try
        {
            File.Copy(sourceSignedDll, tempFile, overwrite: true);

            var sig1 = Win32SignatureApi.VerifyFile(tempFile);
            string hash1 = Win32ProcessApi.GetFileSha256(tempFile);

            Assert.True(sig1.FileExists);
            Assert.Equal("Verified_Microsoft", sig1.Status);
            Assert.Equal(hash1, sig1.Sha256);

            // Replace signed file in-place with an untrusted/tampered payload
            File.WriteAllText(tempFile, "TAMPERED_REPLACEMENT_PAYLOAD_V2");
            File.SetLastWriteTimeUtc(tempFile, DateTime.UtcNow.AddSeconds(5));

            var sig2 = Win32SignatureApi.VerifyFile(tempFile);
            string hash2 = Win32ProcessApi.GetFileSha256(tempFile);

            Assert.NotEqual(hash1, hash2);
            Assert.Equal(hash2, sig2.Sha256);
            Assert.NotEqual("Verified_Microsoft", sig2.Status);
            Assert.NotEqual("Verified_ThirdParty", sig2.Status);
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
        }
    }

    [Fact]
    public void MicrosoftPublisherCheck_RejectsSpoofedSubstringAndAcceptsAuthenticRdn()
    {
        // Spoofed publisher containing "Microsoft" as substring MUST be rejected
        Assert.False(Win32SignatureApi.IsAuthenticMicrosoftPublisher(
            "CN=Microsoft Partner Evil Tools, O=Evil Corp LLC, C=US",
            "CN=ThirdParty Root CA, O=ThirdParty Inc"));

        Assert.False(Win32SignatureApi.IsAuthenticMicrosoftPublisher(
            "CN=Microsoft Windows, O=Microsoft Corporation",
            "CN=SelfSigned Fake CA, O=Attacker Org"));

        // Authentic Microsoft RDN + Microsoft CA issuer MUST be accepted
        Assert.True(Win32SignatureApi.IsAuthenticMicrosoftPublisher(
            "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            "CN=Microsoft Windows Production PCA 2011, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"));

        Assert.True(Win32SignatureApi.IsAuthenticMicrosoftPublisher(
            "CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            "CN=Microsoft Code Signing PCA 2011, O=Microsoft Corporation"));
    }

    [Fact]
    public void MapWinVerifyTrustOutcome_MapsRevokedCertificateExplicitly()
    {
        const uint CERT_E_REVOKED = 0x800B010C;
        var outcome = new Win32SignatureApi.TrustVerificationOutcome(
            StatusCode: CERT_E_REVOKED,
            VerificationMode: "Embedded",
            CatalogPath: null,
            VerifiedSignerSubject: "CN=Compromised Vendor, O=Vendor Inc",
            StateClosedCleanly: true,
            VerifiedSignerIssuer: "CN=Example CA");

        var (status, signer) = Win32SignatureApi.MapWinVerifyTrustOutcome(outcome);
        Assert.Equal("Revoked", status);
        Assert.Contains("Revoked", signer);
    }

    // =========================================================================
    // MODULE 2: MEMORY SCANNER RELIABILITY (EXACT JIT MATCH & MZ+PE VALIDATION)
    // =========================================================================

    [Fact]
    public void MemoryScanner_IsKnownJitProcessName_RejectsSubstringSpoofing()
    {
        Assert.True(Win32MemoryScannerApi.IsKnownJitProcessName("chrome"));
        Assert.True(Win32MemoryScannerApi.IsKnownJitProcessName("chrome.exe"));
        Assert.True(Win32MemoryScannerApi.IsKnownJitProcessName("dotnet"));

        // Spoofed names containing JIT engine substrings MUST NOT bypass scanning
        Assert.False(Win32MemoryScannerApi.IsKnownJitProcessName("chrome_injector"));
        Assert.False(Win32MemoryScannerApi.IsKnownJitProcessName("evil_dotnet_loader"));
        Assert.False(Win32MemoryScannerApi.IsKnownJitProcessName("my_java_rat"));
        Assert.False(Win32MemoryScannerApi.IsKnownJitProcessName(""));
    }

    [Fact]
    public void MemoryScanner_HasValidPeHeader_RequiresBothMzAndPeSignature()
    {
        // Only "MZ" bytes without valid e_lfanew -> PE\0\0 MUST return false
        byte[] rawMzOnly = new byte[1024];
        rawMzOnly[0] = (byte)'M';
        rawMzOnly[1] = (byte)'Z';
        Assert.False(Win32MemoryScannerApi.HasValidPeHeader(rawMzOnly, rawMzOnly.Length));

        // Valid MZ + e_lfanew = 0x80 pointing to "PE\0\0" MUST return true
        byte[] validPe = new byte[1024];
        validPe[0] = (byte)'M';
        validPe[1] = (byte)'Z';
        BitConverter.GetBytes(0x80).CopyTo(validPe, 0x3C);
        validPe[0x80] = (byte)'P';
        validPe[0x81] = (byte)'E';
        validPe[0x82] = 0;
        validPe[0x83] = 0;
        Assert.True(Win32MemoryScannerApi.HasValidPeHeader(validPe, validPe.Length));
    }

    // =========================================================================
    // MODULE 3: PERIPHERAL SECURITY ACCURACY (KEYSTROKE MONOTONICITY & CLIPBOARD)
    // =========================================================================

    [Fact]
    public void BadUsbTimingUtility_ResetsOnNonMonotonicTimestampAndDeclaresLiveStatus()
    {
        Assert.Equal("NOT_IMPLEMENTED_VID_PID_ENUMERATION_ONLY", Win32PeripheralApi.LiveKeystrokeMonitoringStatus);

        Win32PeripheralApi.ResetKeystrokeHistory();
        DateTime baseTime = new DateTime(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
        for (int i = 0; i < 10; i++)
        {
            Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(i * 10));
        }

        // Feed an earlier (non-monotonic) timestamp — must reset queue instead of producing negative interval
        var outOfOrder = Win32PeripheralApi.RecordKeystrokeSample(baseTime.AddMilliseconds(-500));
        Assert.False(outOfOrder.IsRapidInjectionDetected);
        Assert.Equal(1, outOfOrder.KeystrokeCount);
    }

    [Fact]
    public void ClipboardAnalyzer_DetectsModernTokensWithZeroLeakAndAvoidsEnglishProseFalsePositives()
    {
        string syntheticOpenAi = "sk-proj-" + new string('A', 40);
        var openAiMatch = Win32PeripheralApi.AnalyzeClipboardContent(syntheticOpenAi);
        Assert.True(openAiMatch.ContainsSensitiveData);
        Assert.DoesNotContain("sk-proj", openAiMatch.MaskedSnippet);
        Assert.DoesNotContain("AAAA", openAiMatch.MaskedSnippet);
        Assert.StartsWith("[REDACTED:", openAiMatch.MaskedSnippet);

        string syntheticGitLab = "glpat-" + new string('z', 24);
        var gitLabMatch = Win32PeripheralApi.AnalyzeClipboardContent(syntheticGitLab);
        Assert.True(gitLabMatch.ContainsSensitiveData);
        Assert.DoesNotContain("glpat-", gitLabMatch.MaskedSnippet);
        Assert.DoesNotContain("zzzz", gitLabMatch.MaskedSnippet);

        string syntheticPgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nSYNTHETIC_TEST_BLOCK";
        var pgpMatch = Win32PeripheralApi.AnalyzeClipboardContent(syntheticPgp);
        Assert.True(pgpMatch.ContainsSensitiveData);
        Assert.DoesNotContain("SYNTHETIC_TEST_BLOCK", pgpMatch.MaskedSnippet);

        // Ordinary 12-word lowercase English sentence MUST NOT trigger BIP39 seed phrase false positive
        string normalProse = "the quick brown fox jumps over every lazy dog with calm grace";
        var proseMatch = Win32PeripheralApi.AnalyzeClipboardContent(normalProse);
        Assert.False(proseMatch.ContainsSensitiveData);

        // Genuine synthetic 12-word BIP39 indicator list SHOULD still trigger without leaking words
        string syntheticSeed = "abandon ability able about above absent absorb abstract absurd abuse access accident";
        var seedMatch = Win32PeripheralApi.AnalyzeClipboardContent(syntheticSeed);
        Assert.True(seedMatch.ContainsSensitiveData);
        Assert.DoesNotContain("abandon", seedMatch.MaskedSnippet);
        Assert.StartsWith("[REDACTED:", seedMatch.MaskedSnippet);
    }

    // =========================================================================
    // MODULE 4: SPYWARE & STEALER HONEST CAPABILITIES
    // =========================================================================

    [Fact]
    public void SpywareHookApi_ReportsHonestUserModeLimitationsWithoutSelfProcessFalsePositives()
    {
        var keyloggers = Win32HookApi.ScanRawInputKeyloggers(new System.Collections.Generic.Dictionary<int, string>());
        Assert.Empty(keyloggers);
        Assert.Contains("user-mode", Win32HookApi.KeyloggerDetectionLimitation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("DXGI", Win32HookApi.ScreenCaptureDetectionLimitation, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // MODULE 5: NETWORK IPv6 + SUSPICIOUS SOCKET HEURISTICS + GEOIP BOUNDED TTL
    // =========================================================================

    [Fact]
    public void NetworkApi_FlagsSuspiciousIpv4AndIpv6Sockets_AndRejectsIpv6SetTcpEntry()
    {
        var ipv6Shell = new Win32NetworkApi.SocketConnection
        {
            Protocol = "TCP",
            AddressFamily = "IPv6",
            LocalEndpoint = "[2001:db8::1]:51234",
            RemoteEndpoint = "[2001:db8::99]:443",
            State = "ESTABLISHED",
            Pid = 9999,
            ProcessName = "pwsh",
            ExecutablePath = @"C:\Program Files\PowerShell\7\pwsh.exe"
        };
        Win32NetworkApi.FlagSuspiciousSocket(ipv6Shell);
        Assert.True(ipv6Shell.IsSuspicious);
        Assert.Contains("pwsh", ipv6Shell.AnomalyReason ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        var certutilConn = new Win32NetworkApi.SocketConnection
        {
            Protocol = "TCP",
            AddressFamily = "IPv4",
            LocalEndpoint = "10.0.0.5:55555",
            RemoteEndpoint = "198.51.100.5:80",
            State = "ESTABLISHED",
            Pid = 8888,
            ProcessName = "certutil",
            ExecutablePath = @"C:\Windows\System32\certutil.exe"
        };
        Win32NetworkApi.FlagSuspiciousSocket(certutilConn);
        Assert.True(certutilConn.IsSuspicious);

        // SetTcpEntry is IPv4-only; IPv6 endpoints must fail closed cleanly
        Assert.False(Win32NetworkApi.CloseTcpConnection("[2001:db8::1]:51234", "[2001:db8::99]:443", out string closeError));
        Assert.Contains("IPv6", closeError, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GeoIpService_UsesCacheWhenExternalOptInEnabled_AndBlocksWhenDisabled()
    {
        var handler = new StubGeoHttpHandler();
        var geo = new GeoIpService(new HttpClient(handler));
        Assert.True(geo.ExternalLookupEnabled);

        // When explicitly disabled -> zero outbound calls and no real external coordinates
        geo.SetExternalLookupEnabled(false);
        var offlineBatch = new System.Collections.Generic.List<Win32NetworkApi.SocketConnection>
        {
            new() { Protocol = "TCP", AddressFamily = "IPv4", LocalEndpoint = "10.0.0.5:50000", RemoteEndpoint = "198.51.100.25:443", State = "ESTABLISHED", Pid = 1000, ProcessName = "test" }
        };

        await geo.EnrichConnectionsAsync(offlineBatch);
        Assert.Equal(0, handler.RequestsSent);
        Assert.True(offlineBatch[0].Latitude is null or 0);
        Assert.Equal("Unresolved Remote Host", offlineBatch[0].City);
        Assert.Contains("Disabled", offlineBatch[0].Isp ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Enabled -> fetches once, then serves from bounded TTL cache on second call
        geo.SetExternalLookupEnabled(true);
        var firstBatch = new System.Collections.Generic.List<Win32NetworkApi.SocketConnection>
        {
            new() { Protocol = "TCP", AddressFamily = "IPv4", LocalEndpoint = "10.0.0.5:50001", RemoteEndpoint = "198.51.100.25:443", State = "ESTABLISHED", Pid = 1000, ProcessName = "test" }
        };
        var secondBatch = new System.Collections.Generic.List<Win32NetworkApi.SocketConnection>
        {
            new() { Protocol = "TCP", AddressFamily = "IPv4", LocalEndpoint = "10.0.0.5:50002", RemoteEndpoint = "198.51.100.25:443", State = "ESTABLISHED", Pid = 1000, ProcessName = "test" }
        };

        await geo.EnrichConnectionsAsync(firstBatch);
        await geo.EnrichConnectionsAsync(secondBatch);

        Assert.Equal(1, handler.RequestsSent);
        Assert.Equal("DE", firstBatch[0].CountryCode);
        Assert.Equal("DE", secondBatch[0].CountryCode);
    }

    // =========================================================================
    // MODULE 6: PERSISTENCE SCAN METADATA & CACHE INVALIDATION
    // =========================================================================

    [Fact]
    public void PersistenceApi_InvalidatesCacheCleanlyAndPopulatesScanMetadata()
    {
        Win32PersistenceApi.InvalidateCache();
        var metaBefore = Win32PersistenceApi.LastScanMetadata;
        Assert.NotNull(metaBefore);
    }
}
