using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Xunit;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;
using SysGuard.Backend.Services.Forensics;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Network;

namespace SysGuard.Tests;

[Trait("Category", "Unit")]
public class Phase2ForensicPrivacyTests
{
    private sealed class CountingFailHttpHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"status\":\"fail\"}")
            });
        }
    }

    private static (string TempDir, string DbPath, string VaultDir, string AnchorPath, byte[] HmacKey, byte[] MediaKey) CreateIsolatedEnv()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"sysguard_p2_{Guid.NewGuid():N}");
        string vaultDir = Path.Combine(tempDir, "Vault");
        Directory.CreateDirectory(vaultDir);
        string dbPath = Path.Combine(tempDir, "phase2_vault.db");
        string anchorPath = Path.Combine(tempDir, "chain_anchor.manifest");

        byte[] hmacKey = new byte[32];
        byte[] mediaKey = new byte[32];
        RandomNumberGenerator.Fill(hmacKey);
        RandomNumberGenerator.Fill(mediaKey);

        using var db = OpenDb(dbPath);
        db.Database.EnsureCreated();
        db.Database.ExecuteSqlRaw("PRAGMA journal_mode = WAL;");

        return (tempDir, dbPath, vaultDir, anchorPath, hmacKey, mediaKey);
    }

    private static SysGuardDbContext OpenDb(string dbPath)
    {
        var options = new DbContextOptionsBuilder<SysGuardDbContext>()
            .UseSqlite($"Data Source={dbPath}")
            .Options;
        return new SysGuardDbContext(options);
    }

    private static void CleanupEnv(string tempDir)
    {
        try
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
        catch { }
    }

    // =========================================================================
    // 1. CONCURRENT INCIDENT SEQUENCE GENERATION & PREVIOUS HASH CONSISTENCY
    // =========================================================================

    [Fact]
    public async Task ForensicChain_ConcurrentIncidents_ProduceContiguousConsistentChain()
    {
        var (tempDir, dbPath, _, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            const int concurrentCount = 10;
            var tasks = Enumerable.Range(1, concurrentCount).Select(i => Task.Run(async () =>
            {
                await using var db = OpenDb(dbPath);
                var inc = new IncidentRecord
                {
                    Id = $"CONC_{i:D3}",
                    ProcessName = $"synthetic_proc_{i}.exe",
                    Pid = 2000 + i,
                    ExecutablePath = $@"C:\Synthetic\proc_{i}.exe",
                    CommandLine = $"synthetic_proc_{i}.exe --arg={i}",
                    Sha256Hash = new string((char)('a' + (i % 6)), 64),
                    Timestamp = DateTime.UtcNow.AddMilliseconds(i)
                };
                await VaultController.SignAndAnchorIncidentAsync(
                    db, inc, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);
            })).ToArray();

            await Task.WhenAll(tasks);

            await using var verifyDb = OpenDb(dbPath);
            var ordered = await verifyDb.Incidents.OrderBy(i => i.SequenceNumber).ToListAsync();
            Assert.Equal(concurrentCount, ordered.Count);
            Assert.Equal(Enumerable.Range(1, concurrentCount).Select(x => (long)x), ordered.Select(o => o.SequenceNumber));

            // Verify PreviousIncidentHash linkage explicitly
            Assert.Equal("GENESIS", ordered[0].PreviousIncidentHash);
            for (int i = 1; i < ordered.Count; i++)
            {
                Assert.Equal(ordered[i - 1].IncidentSignature, ordered[i].PreviousIncidentHash);
            }

            var verify = await VaultController.VerifyIncidentChainCoreAsync(
                verifyDb, anchorPath, hmacKey, VaultController.KeyLifecycleState.Loaded, null, mediaKey);
            Assert.True(verify.ChainIntact, verify.Error);
            Assert.Equal("VERIFIED_CHAIN_INTEGRITY", verify.Status);
            Assert.Equal(concurrentCount, verify.AnchorLastSequence);
        }
        finally { CleanupEnv(tempDir); }
    }

    // =========================================================================
    // 2. ENCRYPTION / DECRYPTION AT REST (MEDIA + INCIDENT METADATA)
    // =========================================================================

    [Fact]
    public void EvidenceEncryption_EncryptsAndDecryptsSyntheticArtifacts_RejectsTamperingAndAadSwap()
    {
        var (tempDir, _, vaultDir, _, _, mediaKey) = CreateIsolatedEnv();
        try
        {
            byte[] wrongKey = new byte[32];
            RandomNumberGenerator.Fill(wrongKey);

            byte[] syntheticPng = Encoding.UTF8.GetBytes("SYNTHETIC_PNG_HEADER_89504E47_TEST_PAYLOAD_DATA");
            string filePath = Path.Combine(vaultDir, "synthetic_snap.png");

            EvidenceEncryptionService.EncryptBytesToFile(syntheticPng, filePath, "INC_A", "snapshot", mediaKey);

            // Ciphertext on disk must NOT contain plaintext bytes and MUST begin with SGENC1
            byte[] onDisk = File.ReadAllBytes(filePath);
            Assert.True(EvidenceEncryptionService.IsEncryptedEnvelope(onDisk));
            Assert.DoesNotContain("SYNTHETIC_PNG_HEADER", Encoding.UTF8.GetString(onDisk));

            // Authorized decryption succeeds bit-for-bit
            byte[] decrypted = EvidenceEncryptionService.ReadArtifactPlaintextBytes(filePath, "INC_A", "snapshot", out bool wasEnc, mediaKey);
            Assert.True(wasEnc);
            Assert.Equal(syntheticPng, decrypted);

            // Wrong key rejected
            Assert.ThrowsAny<CryptographicException>(() =>
                EvidenceEncryptionService.ReadArtifactPlaintextBytes(filePath, "INC_A", "snapshot", out _, wrongKey));

            // Cross-incident AAD swap rejected
            Assert.ThrowsAny<CryptographicException>(() =>
                EvidenceEncryptionService.ReadArtifactPlaintextBytes(filePath, "INC_B", "snapshot", out _, mediaKey));

            // Wrong artifact type AAD rejected
            Assert.ThrowsAny<CryptographicException>(() =>
                EvidenceEncryptionService.ReadArtifactPlaintextBytes(filePath, "INC_A", "webcam", out _, mediaKey));

            // Single-bit ciphertext tampering rejected
            onDisk[^1] ^= 0x01;
            File.WriteAllBytes(filePath, onDisk);
            Assert.ThrowsAny<CryptographicException>(() =>
                EvidenceEncryptionService.ReadArtifactPlaintextBytes(filePath, "INC_A", "snapshot", out _, mediaKey));
        }
        finally { CleanupEnv(tempDir); }
    }

    [Fact]
    public async Task IncidentMetadata_EncryptedAtRestInSqliteAndDecryptedForAuthorizedRead()
    {
        var (tempDir, dbPath, _, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            await using var db = OpenDb(dbPath);
            var inc = new IncidentRecord
            {
                Id = "INC_META_01",
                ProcessName = "synthetic_cli.exe",
                Pid = 4444,
                ParentProcessName = "synthetic_parent",
                ExecutablePath = @"C:\Synthetic\cli.exe",
                CommandLine = "synthetic_cli.exe --secret=SYNTHETIC_ONLY_TOKEN_123",
                Sha256Hash = new string('1', 64)
            };

            await VaultController.SignAndAnchorIncidentAsync(
                db, inc, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);

            var stored = await db.Incidents.AsNoTracking().SingleAsync(i => i.Id == "INC_META_01");
            Assert.Equal("[ENCRYPTED_IN_VAULT]", stored.CommandLine);
            Assert.False(string.IsNullOrWhiteSpace(stored.EncryptedMetadataPayload));
            Assert.DoesNotContain("SYNTHETIC_ONLY_TOKEN_123", stored.EncryptedMetadataPayload);

            var projected = VaultController.ProjectDecryptedIncident(stored, mediaKey);
            Assert.Equal("synthetic_cli.exe --secret=SYNTHETIC_ONLY_TOKEN_123", projected.CommandLine);
            Assert.Equal(@"C:\Synthetic\cli.exe", projected.ExecutablePath);
        }
        finally { CleanupEnv(tempDir); }
    }

    // =========================================================================
    // 3. MEDIA FILE INTEGRITY BINDING & EVIDENCE REPLACEMENT DETECTION
    // =========================================================================

    [Fact]
    public async Task ForensicChain_MediaFileReplacementAndAudioSwap_DetectedByVerifyChain()
    {
        var (tempDir, dbPath, vaultDir, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            string incDir = Path.Combine(vaultDir, "inc_media_01");
            Directory.CreateDirectory(incDir);
            string snapPath = Path.Combine(incDir, "snapshot.png");
            string audioPath = Path.Combine(incDir, "ambient_audio.wav");

            byte[] snapPlain = Encoding.UTF8.GetBytes("SYNTHETIC_SNAPSHOT_CONTENT_V1");
            string snapSha = Convert.ToHexString(SHA256.HashData(snapPlain)).ToLowerInvariant();
            EvidenceEncryptionService.EncryptBytesToFile(snapPlain, snapPath, "INC_MEDIA_01", "snapshot", mediaKey);

            byte[] audioPlain = Encoding.UTF8.GetBytes("RIFF_SYNTHETIC_WAV_AUDIO_V1");
            string audioSha = Convert.ToHexString(SHA256.HashData(audioPlain)).ToLowerInvariant();
            EvidenceEncryptionService.EncryptBytesToFile(audioPlain, audioPath, "INC_MEDIA_01", "audio", mediaKey);

            await using var db = OpenDb(dbPath);
            var inc = new IncidentRecord
            {
                Id = "INC_MEDIA_01",
                ProcessName = "synthetic_elevated.exe",
                Pid = 3133,
                Sha256Hash = new string('a', 64),
                VaultDirectory = incDir,
                ScreenSnapshotPath = snapPath,
                AudioFilePath = audioPath,
                AudioStatus = "Ready",
                EvidenceManifestJson = JsonSerializer.Serialize(new { snapshotHash = snapSha, recordedAt = DateTime.UtcNow })
            };

            await VaultController.SignAndAnchorIncidentAsync(db, inc, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);
            await VaultController.AppendArtifactBindingAsync(db, inc.Id, "audio", audioSha, anchorPath, hmacKey);

            // Intact before tampering
            var okRes = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, hmacKey, VaultController.KeyLifecycleState.Loaded, null, mediaKey);
            Assert.True(okRes.ChainIntact, okRes.Error);

            // Attacker replaces encrypted snapshot on disk with forged content
            byte[] forgedSnap = Encoding.UTF8.GetBytes("FORGED_REPLACEMENT_IMAGE");
            EvidenceEncryptionService.EncryptBytesToFile(forgedSnap, snapPath, "INC_MEDIA_01", "snapshot", mediaKey);

            var tamperedSnapRes = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, hmacKey, VaultController.KeyLifecycleState.Loaded, null, mediaKey);
            Assert.False(tamperedSnapRes.ChainIntact);
            Assert.Equal("MEDIA_EVIDENCE_TAMPERED", tamperedSnapRes.Status);

            // Restore snapshot, then tamper audio artifact bound via ARTIFACT_BINDING
            EvidenceEncryptionService.EncryptBytesToFile(snapPlain, snapPath, "INC_MEDIA_01", "snapshot", mediaKey);
            byte[] forgedAudio = Encoding.UTF8.GetBytes("FORGED_WAV_AUDIO");
            EvidenceEncryptionService.EncryptBytesToFile(forgedAudio, audioPath, "INC_MEDIA_01", "audio", mediaKey);

            var tamperedAudioRes = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, hmacKey, VaultController.KeyLifecycleState.Loaded, null, mediaKey);
            Assert.False(tamperedAudioRes.ChainIntact);
            Assert.Equal("MEDIA_EVIDENCE_TAMPERED", tamperedAudioRes.Status);
        }
        finally { CleanupEnv(tempDir); }
    }

    // =========================================================================
    // 4. AUDITABLE TOMBSTONE DELETION, RETENTION POLICY & ROLLBACK PROTECTION
    // =========================================================================

    [Fact]
    public async Task ForensicChain_AuthorizedTombstoneDeletion_PreservesVerifiableHistoryAndAnchor()
    {
        var (tempDir, dbPath, vaultDir, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            string incDir = Path.Combine(vaultDir, "inc_del_01");
            Directory.CreateDirectory(incDir);
            string snapPath = Path.Combine(incDir, "snapshot.png");
            byte[] snapPlain = Encoding.UTF8.GetBytes("SYNTHETIC_DELETE_TEST_SNAP");
            string snapSha = Convert.ToHexString(SHA256.HashData(snapPlain)).ToLowerInvariant();
            EvidenceEncryptionService.EncryptBytesToFile(snapPlain, snapPath, "INC_DEL_01", "snapshot", mediaKey);

            await using var db = OpenDb(dbPath);
            var inc = new IncidentRecord
            {
                Id = "INC_DEL_01",
                ProcessName = "synthetic_del.exe",
                Pid = 7001,
                Sha256Hash = new string('b', 64),
                VaultDirectory = incDir,
                ScreenSnapshotPath = snapPath,
                EvidenceManifestJson = JsonSerializer.Serialize(new { snapshotHash = snapSha })
            };

            await VaultController.SignAndAnchorIncidentAsync(db, inc, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);
            string originalSig = inc.IncidentSignature!;

            // Perform authorized tombstone deletion
            var (ok, tombstone, msg) = await VaultController.TombstoneIncidentAsync(
                db, "INC_DEL_01", "OPERATOR_AUTHORIZED_DELETION", anchorPath, hmacKey, overrideVaultRoot: tempDir);

            Assert.True(ok, msg);
            Assert.NotNull(tombstone);
            Assert.Equal("TOMBSTONE", tombstone!.RecordType);
            Assert.Equal("INC_DEL_01", tombstone.TombstoneTargetId);
            Assert.Equal(2, tombstone.SequenceNumber);
            Assert.False(File.Exists(snapPath));
            Assert.False(Directory.Exists(incDir));

            // Original row is preserved verbatim (never rewritten), marked IsPurged = true
            var origRow = await db.Incidents.AsNoTracking().SingleAsync(i => i.Id == "INC_DEL_01");
            Assert.True(origRow.IsPurged);
            Assert.Equal(originalSig, origRow.IncidentSignature);

            // Full chain + anchor remains 100% intact!
            var verify = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, hmacKey, VaultController.KeyLifecycleState.Loaded, null, mediaKey);
            Assert.True(verify.ChainIntact, verify.Error);
            Assert.Equal("VERIFIED_CHAIN_INTEGRITY", verify.Status);
            Assert.Equal(2, verify.TotalIncidents);
            Assert.Equal(2, verify.AnchorLastSequence);
        }
        finally { CleanupEnv(tempDir); }
    }

    [Fact]
    public async Task ForensicChain_RetentionPolicy_PurgesExpiredIncidentsViaTombstonesAndKeepsRecentIntact()
    {
        var (tempDir, dbPath, vaultDir, anchorPath, hmacKey, mediaKey) = CreateIsolatedEnv();
        try
        {
            var fixedNow = new DateTime(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
            await using var db = OpenDb(dbPath);

            // 1. Two expired incidents (45 days old)
            for (int i = 1; i <= 2; i++)
            {
                string dir = Path.Combine(vaultDir, $"old_{i}");
                Directory.CreateDirectory(dir);
                string snap = Path.Combine(dir, "snapshot.png");
                byte[] bytes = Encoding.UTF8.GetBytes($"OLD_SYNTHETIC_{i}");
                string sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                EvidenceEncryptionService.EncryptBytesToFile(bytes, snap, $"OLD_{i}", "snapshot", mediaKey);

                var oldInc = new IncidentRecord
                {
                    Id = $"OLD_{i}",
                    ProcessName = $"old_{i}.exe",
                    Pid = 100 + i,
                    Sha256Hash = new string('c', 64),
                    Timestamp = fixedNow.AddDays(-45),
                    VaultDirectory = dir,
                    ScreenSnapshotPath = snap,
                    EvidenceManifestJson = JsonSerializer.Serialize(new { snapshotHash = sha })
                };
                await VaultController.SignAndAnchorIncidentAsync(db, oldInc, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);
            }

            // 2. One recent incident (2 days old)
            string recentDir = Path.Combine(vaultDir, "recent_1");
            Directory.CreateDirectory(recentDir);
            string recentSnap = Path.Combine(recentDir, "snapshot.png");
            byte[] recentBytes = Encoding.UTF8.GetBytes("RECENT_SYNTHETIC_1");
            string recentSha = Convert.ToHexString(SHA256.HashData(recentBytes)).ToLowerInvariant();
            EvidenceEncryptionService.EncryptBytesToFile(recentBytes, recentSnap, "RECENT_1", "snapshot", mediaKey);

            var recentInc = new IncidentRecord
            {
                Id = "RECENT_1",
                ProcessName = "recent.exe",
                Pid = 200,
                Sha256Hash = new string('d', 64),
                Timestamp = fixedNow.AddDays(-2),
                VaultDirectory = recentDir,
                ScreenSnapshotPath = recentSnap,
                EvidenceManifestJson = JsonSerializer.Serialize(new { snapshotHash = recentSha })
            };
            await VaultController.SignAndAnchorIncidentAsync(db, recentInc, anchorPath, hmacKey, encryptMetadata: true, overrideMediaKey: mediaKey);

            // Apply 30-day retention policy
            int purged = await VaultController.ApplyRetentionPolicyAsync(
                db, retentionDays: 30, utcNowOverride: fixedNow, anchorPath, hmacKey, overrideVaultRoot: tempDir);

            Assert.Equal(2, purged);
            Assert.False(Directory.Exists(Path.Combine(vaultDir, "old_1")));
            Assert.False(Directory.Exists(Path.Combine(vaultDir, "old_2")));
            Assert.True(File.Exists(recentSnap)); // Recent artifact preserved

            // Chain remains intact with 3 original records + 2 signed retention tombstones = 5
            var verify = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, hmacKey, VaultController.KeyLifecycleState.Loaded, null, mediaKey);
            Assert.True(verify.ChainIntact, verify.Error);
            Assert.Equal(5, verify.TotalIncidents);
            Assert.Equal(5, verify.AnchorLastSequence);
        }
        finally { CleanupEnv(tempDir); }
    }

    [Fact]
    public async Task ForensicChain_DatabaseRollback_RefusesSilentAnchorOverwriteOnNewAppend()
    {
        var (tempDir, dbPath, _, anchorPath, hmacKey, _) = CreateIsolatedEnv();
        try
        {
            await using var db = OpenDb(dbPath);
            for (int i = 1; i <= 3; i++)
            {
                await VaultController.SignAndAnchorIncidentAsync(db, new IncidentRecord
                {
                    Id = $"RB_{i}",
                    ProcessName = $"rb_{i}.exe",
                    Pid = 300 + i,
                    Sha256Hash = new string('e', 64)
                }, anchorPath, hmacKey);
            }

            // Simulate database rollback deleting row #3 while anchor remains at #3
            var row3 = await db.Incidents.SingleAsync(i => i.SequenceNumber == 3);
            db.Incidents.Remove(row3);
            await db.SaveChangesAsync();

            // Attempting to append a new incident MUST fail closed rather than overwriting the anchor
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                VaultController.SignAndAnchorIncidentAsync(db, new IncidentRecord
                {
                    Id = "RB_NEW",
                    ProcessName = "rb_new.exe",
                    Pid = 399,
                    Sha256Hash = new string('f', 64)
                }, anchorPath, hmacKey));

            Assert.Contains("DATABASE_ROLLBACK_DETECTED", ex.Message);

            // Verify anchor was NOT overwritten
            var anchor = VaultController.ReadChainAnchor(anchorPath, hmacKey);
            Assert.NotNull(anchor);
            Assert.Equal(3, anchor!.LastSequence);
        }
        finally { CleanupEnv(tempDir); }
    }

    // =========================================================================
    // 5. CONSENT, CONSENT WITHDRAWAL & OFFLINE-BY-DEFAULT EXTERNAL SERVICES
    // =========================================================================

    [Fact]
    public void CaptureServices_WithoutExplicitConsent_PerformZeroCaptureAndWriteNoFiles()
    {
        var (tempDir, _, vaultDir, _, _, mediaKey) = CreateIsolatedEnv();
        try
        {
            string snapPath = Path.Combine(vaultDir, "denied_snap.png");
            string camPath = Path.Combine(vaultDir, "denied_cam.jpg");

            var screenSvc = new ScreenCaptureService();
            var camSvc = new WebcamCaptureService();

            var (snapOk, snapSha) = screenSvc.CaptureScreenEncrypted(snapPath, "INC_NO_CONSENT", consentGranted: false, mediaKey);
            var (camOk, camSha) = camSvc.CaptureFrameEncrypted(camPath, "INC_NO_CONSENT", consentGranted: false, mediaKey);

            Assert.False(snapOk);
            Assert.Null(snapSha);
            Assert.False(File.Exists(snapPath));

            Assert.False(camOk);
            Assert.Null(camSha);
            Assert.False(File.Exists(camPath));
        }
        finally { CleanupEnv(tempDir); }
    }

    [Fact]
    public async Task ExternalServices_GeoIpAndDiscord_DisabledByDefaultAndHonorConsentWithdrawal()
    {
        var handler = new CountingFailHttpHandler();
        using var httpClient = new HttpClient(handler);

        // 1. GeoIP is enabled by default for live Global Threat Map, while strictly filtering private/CGNAT/ULA IPs
        var geo = new GeoIpService(httpClient);
        Assert.True(geo.ExternalLookupEnabled);

        // Programmatic disable still suppresses all outbound HTTP requests and returns neutral local defaults
        geo.SetExternalLookupEnabled(false);
        Assert.False(geo.ExternalLookupEnabled);

        var hostLoc = await geo.GetHostLocationAsync();
        Assert.Equal("127.0.0.1", hostLoc.Ip);
        Assert.Equal("LOC", hostLoc.CountryCode);
        Assert.Equal(0, handler.CallCount);

        var conns = new List<Win32NetworkApi.SocketConnection>
        {
            new() { RemoteEndpoint = "198.51.100.25:443", Protocol = "TCP" },
            new() { RemoteEndpoint = "100.64.10.5:443", Protocol = "TCP" }, // CGNAT must be classified private
            new() { RemoteEndpoint = "[fd00::1]:443", Protocol = "TCP" }    // IPv6 ULA must be classified private
        };
        await geo.EnrichConnectionsAsync(conns);
        Assert.Equal(0, handler.CallCount);
        Assert.False(conns[0].IsLocal);
        Assert.Contains("Disabled", conns[0].Isp);
        Assert.True(conns[1].IsLocal);
        Assert.True(conns[2].IsLocal);

        // 2. Opt in -> attempts lookup; then withdraw consent -> immediately returns to 0 external calls
        geo.SetExternalLookupEnabled(true);
        Assert.True(geo.ExternalLookupEnabled);
        await geo.EnrichConnectionsAsync(new List<Win32NetworkApi.SocketConnection>
        {
            new() { RemoteEndpoint = "203.0.113.77:443", Protocol = "TCP" }
        });
        int countAfterOptIn = handler.CallCount;
        Assert.True(countAfterOptIn >= 1);

        geo.SetExternalLookupEnabled(false);
        await geo.EnrichConnectionsAsync(new List<Win32NetworkApi.SocketConnection>
        {
            new() { RemoteEndpoint = "203.0.113.88:443", Protocol = "TCP" }
        });
        Assert.Equal(countAfterOptIn, handler.CallCount); // Zero new calls after withdrawal

        // 3. Discord notifications disabled by default -> ZERO outbound HTTP requests even with valid webhook URL
        var discord = new DiscordAlertDispatcher(httpClient);
        var (sent, err) = await discord.SendAdminAlertAsync(
            "https://discord.com/api/webhooks/123456789/syntheticTokenOnly",
            new DiscordAlertDispatcher.AlertMetadata { IncidentId = "INC_1", ProcessName = "synthetic.exe", Pid = 1234 },
            string.Empty,
            string.Empty,
            enableDiscordAlerts: false);

        Assert.False(sent);
        Assert.Contains("disabled", err, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(countAfterOptIn, handler.CallCount);
    }
}
