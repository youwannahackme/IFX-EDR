using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Xunit;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Data;
using SysGuard.Backend.Data.Entities;

namespace SysGuard.Tests
{
    [Trait("Category", "Unit")]
    public class EvidenceVaultTests
    {
        private static (SysGuardDbContext Db, string TempDir, string DbPath, string AnchorPath, byte[] Key) CreateIsolatedVaultEnv()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"sysguard_vault_test_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string dbPath = Path.Combine(tempDir, "test_vault.db");
            string anchorPath = Path.Combine(tempDir, "chain_anchor.manifest");

            var options = new DbContextOptionsBuilder<SysGuardDbContext>()
                .UseSqlite($"Data Source={dbPath}")
                .Options;

            var db = new SysGuardDbContext(options);
            db.Database.EnsureCreated();

            byte[] key = new byte[32];
            RandomNumberGenerator.Fill(key);

            return (db, tempDir, dbPath, anchorPath, key);
        }

        private static void CleanupVaultEnv(SysGuardDbContext db, string tempDir)
        {
            try
            {
                db.Database.CloseConnection();
                db.Dispose();
                Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
            }
            catch { }
        }

        private static async Task SeedSignedIncidentsAsync(SysGuardDbContext db, string anchorPath, byte[] key, int count, int startIndex = 1)
        {
            DateTime baseTime = new DateTime(2026, 11, 30, 12, 0, 0, DateTimeKind.Utc);
            for (int i = startIndex; i < startIndex + count; i++)
            {
                var inc = new IncidentRecord
                {
                    Id = $"INC_{i:D3}",
                    Timestamp = baseTime.AddMinutes(i),
                    ProcessName = $"proc_{i}.exe",
                    Pid = 1000 + i,
                    Sha256Hash = $"hash_{i:D64}".Substring(0, 64)
                };
                await VaultController.SignAndAnchorIncidentAsync(db, inc, anchorPath, key);
            }
        }

        [Fact]
        public void ComputeIncidentSignature_GeneratesConsistentDeterministicHmac()
        {
            byte[] key = new byte[32];
            RandomNumberGenerator.Fill(key);
            DateTime now = new DateTime(2026, 11, 30, 12, 0, 0, DateTimeKind.Utc);
            var incident = new IncidentRecord
            {
                SequenceNumber = 1,
                Id = "ALERT_01",
                Timestamp = now,
                ProcessName = "powershell.exe",
                Pid = 1234,
                Sha256Hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            };

            string sig1 = VaultController.ComputeIncidentSignature(incident, "GENESIS", key);
            string sig2 = VaultController.ComputeIncidentSignature(incident, "GENESIS", key);

            Assert.NotNull(sig1);
            Assert.Equal(64, sig1.Length);
            Assert.Equal(sig1, sig2);
        }

        [Fact]
        public async Task VerifyChain_ValidThreeIncidentChain_PassesIntact()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 3);
                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.True(result.ChainIntact);
                Assert.Equal("VERIFIED_CHAIN_INTEGRITY", result.Status);
                Assert.Equal(3, result.TotalIncidents);
                Assert.Equal(3, result.AnchorLastSequence);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_ModifiedIncidentPayload_DetectsTampering()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 3);

                // Attacker tampers with PID of record #2 directly in SQLite
                var inc2 = await db.Incidents.FirstAsync(i => i.SequenceNumber == 2);
                inc2.Pid = 9999;
                await db.SaveChangesAsync();

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Equal("CHAIN_TAMPERING_DETECTED", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_InvalidHmacSignature_DetectsTampering()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 2);

                var inc1 = await db.Incidents.FirstAsync(i => i.SequenceNumber == 1);
                inc1.IncidentSignature = new string('F', 64);
                await db.SaveChangesAsync();

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Equal("CHAIN_TAMPERING_DETECTED", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_DeletedMiddleIncident_DetectsSequenceGap()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 3);

                var inc2 = await db.Incidents.FirstAsync(i => i.SequenceNumber == 2);
                db.Incidents.Remove(inc2);
                await db.SaveChangesAsync();

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Equal("SEQUENCE_GAP_OR_REORDER_DETECTED", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_ReorderedIncidents_DetectsTampering()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 3);

                // Swap SequenceNumbers of #1 and #2
                var inc1 = await db.Incidents.FirstAsync(i => i.Id == "INC_001");
                var inc2 = await db.Incidents.FirstAsync(i => i.Id == "INC_002");
                inc1.SequenceNumber = 2;
                inc2.SequenceNumber = 1;
                await db.SaveChangesAsync();

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Equal("CHAIN_TAMPERING_DETECTED", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_DeletedTrailingIncidents_DetectsSuffixTruncationViaAnchor()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 4);

                // Delete trailing records #3 and #4 while leaving #1 and #2 intact
                var trailing = await db.Incidents.Where(i => i.SequenceNumber >= 3).ToListAsync();
                db.Incidents.RemoveRange(trailing);
                await db.SaveChangesAsync();

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Contains("CHAIN_SUFFIX_DELETION_DETECTED", result.Status);
                Assert.Equal(4, result.AnchorLastSequence);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_EmptyDatabaseWithExistingAnchor_DetectsDatabaseWipe()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 3);

                // Wipe entire Incidents table
                db.Incidents.RemoveRange(db.Incidents);
                await db.SaveChangesAsync();

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Equal("DATABASE_WIPED_OR_ROLLED_BACK", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_ModifiedAnchorFile_DetectsAnchorTampering()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 3);

                // Tamper with anchor manifest JSON on disk
                string originalJson = await File.ReadAllTextAsync(anchorPath);
                string forgedJson = originalJson.Replace("\"LastSequence\":3", "\"LastSequence\":2");
                await File.WriteAllTextAsync(anchorPath, forgedJson);

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Contains("ANCHOR_FILE_TAMPERED", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_DeletedAnchorFileWithIncidents_DetectsMissingAnchor()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 2);

                File.Delete(anchorPath);

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Contains("ANCHOR_FILE_MISSING", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task VerifyChain_StaleRolledBackAnchor_DetectsAnchorRollback()
        {
            var (db, tempDir, _, anchorPath, key) = CreateIsolatedVaultEnv();
            try
            {
                await SeedSignedIncidentsAsync(db, anchorPath, key, 1, startIndex: 1);
                string oldAnchorSnapshot = await File.ReadAllTextAsync(anchorPath);

                await SeedSignedIncidentsAsync(db, anchorPath, key, 2, startIndex: 2); // now at seq 3
                // Replace current anchor with stale seq #1 anchor
                await File.WriteAllTextAsync(anchorPath, oldAnchorSnapshot);

                var result = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, key, VaultController.KeyLifecycleState.Loaded);

                Assert.False(result.ChainIntact);
                Assert.Contains("ANCHOR_ROLLBACK_DETECTED", result.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }

        [Fact]
        public async Task DpapiKeyLifecycle_GenesisAndRestartReload_PreservesIdenticalKey()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"sysguard_dpapi_ok_{Guid.NewGuid():N}");
            string keyPath = Path.Combine(tempDir, "vault_hmac.key");
            try
            {
                byte[] genesisKey = VaultController.LoadOrCreateDpapiKey(keyPath, out var state1, out var err1);
                Assert.Equal(VaultController.KeyLifecycleState.GenesisCreated, state1);
                Assert.Equal(32, genesisKey.Length);
                Assert.True(string.IsNullOrEmpty(err1));
                Assert.True(File.Exists(keyPath));

                // Simulate application restart loading the same DPAPI-protected key
                byte[] reloadedKey = VaultController.LoadOrCreateDpapiKey(keyPath, out var state2, out var err2);
                Assert.Equal(VaultController.KeyLifecycleState.Loaded, state2);
                Assert.Equal(genesisKey, reloadedKey);
                Assert.True(string.IsNullOrEmpty(err2));
            }
            finally
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
            }
            await Task.CompletedTask;
        }

        [Fact]
        public async Task DpapiKeyLifecycle_CorruptedKeyFile_NeverSilentlyRegeneratesAndFailsClosed()
        {
            var (db, tempDir, _, anchorPath, _) = CreateIsolatedVaultEnv();
            string keyPath = Path.Combine(tempDir, "corrupt_vault_hmac.key");
            try
            {
                byte[] corruptBytes = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };
                await File.WriteAllBytesAsync(keyPath, corruptBytes);

                byte[] loaded = VaultController.LoadOrCreateDpapiKey(keyPath, out var state, out var err);

                // Must fail closed and NEVER overwrite the corrupted keyfile
                Assert.Equal(VaultController.KeyLifecycleState.CorruptOrUnavailable, state);
                Assert.Empty(loaded);
                Assert.False(string.IsNullOrWhiteSpace(err));
                Assert.Equal(corruptBytes, await File.ReadAllBytesAsync(keyPath));

                // VerifyIncidentChainCoreAsync must refuse verification and report KEY_DECRYPTION_FAILED
                var verifyResult = await VaultController.VerifyIncidentChainCoreAsync(db, anchorPath, loaded, state, err);
                Assert.False(verifyResult.ChainIntact);
                Assert.Equal("KEY_DECRYPTION_FAILED", verifyResult.Status);
            }
            finally { CleanupVaultEnv(db, tempDir); }
        }
    }
}
