using System;
using System.IO;
using System.Threading;
using Xunit;
using SysGuard.Backend.Services.Background;
using SysGuard.Backend.Services.Native;

namespace SysGuard.Tests
{
    [Trait("Category", "Unit")]
    public class RansomwareCanaryTests
    {
        private const string CANARY_HEADER = "SYSGUARD_PROTECTED_CANARY_VAULT_DO_NOT_MODIFY_V1";

        [Fact]
        public void EvaluateCanaryIntegrity_UnmodifiedFile_ReturnsIntact()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"canary_intact_{Guid.NewGuid():N}.docx");
            try
            {
                File.WriteAllText(tempFile, $"{CANARY_HEADER}\nFINANCIAL_AUDIT_DATA\nCreated: 2026-11-30");
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(tempFile);

                var status = RansomwareCanaryService.EvaluateCanaryIntegrity(tempFile, baseline);
                Assert.Equal(RansomwareCanaryService.CanaryIntegrityStatus.Intact, status);
            }
            finally { if (File.Exists(tempFile)) File.Delete(tempFile); }
        }

        [Fact]
        public void EvaluateCanaryIntegrity_AppendedPayload_ReturnsSizeAnomaly()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"canary_append_{Guid.NewGuid():N}.xlsx");
            try
            {
                File.WriteAllText(tempFile, $"{CANARY_HEADER}\nFINANCIAL_DATA_V1");
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(tempFile);

                File.AppendAllText(tempFile, "\nYOUR_FILES_HAVE_BEEN_ENCRYPTED");

                var status = RansomwareCanaryService.EvaluateCanaryIntegrity(tempFile, baseline);
                Assert.Equal(RansomwareCanaryService.CanaryIntegrityStatus.SizeAnomaly, status);
            }
            finally { if (File.Exists(tempFile)) File.Delete(tempFile); }
        }

        [Fact]
        public void EvaluateCanaryIntegrity_TruncatedPayload_ReturnsSizeAnomaly()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"canary_trunc_{Guid.NewGuid():N}.pdf");
            try
            {
                File.WriteAllText(tempFile, $"{CANARY_HEADER}\nTAX_RECORDS_CONFIDENTIAL_KEY");
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(tempFile);

                File.WriteAllText(tempFile, "SHORT");

                var status = RansomwareCanaryService.EvaluateCanaryIntegrity(tempFile, baseline);
                Assert.Equal(RansomwareCanaryService.CanaryIntegrityStatus.SizeAnomaly, status);
            }
            finally { if (File.Exists(tempFile)) File.Delete(tempFile); }
        }

        [Fact]
        public void EvaluateCanaryIntegrity_InPlaceStreamCipher_ReturnsHashMismatch()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"canary_xor_{Guid.NewGuid():N}.txt");
            try
            {
                byte[] original = new byte[256];
                for (int i = 0; i < original.Length; i++) original[i] = (byte)(i & 0xFF);
                File.WriteAllBytes(tempFile, original);
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(tempFile);

                // Stream-cipher-like in-place XOR transformation keeping identical file length
                byte[] encrypted = new byte[256];
                for (int i = 0; i < original.Length; i++) encrypted[i] = (byte)(original[i] ^ 0x5A);
                File.WriteAllBytes(tempFile, encrypted);

                Assert.Equal(baseline.Size, new FileInfo(tempFile).Length);
                var status = RansomwareCanaryService.EvaluateCanaryIntegrity(tempFile, baseline);
                Assert.Equal(RansomwareCanaryService.CanaryIntegrityStatus.HashMismatch, status);
            }
            finally { if (File.Exists(tempFile)) File.Delete(tempFile); }
        }

        [Fact]
        public void EvaluateCanaryIntegrity_FileDeletion_ReturnsDeletedOrRenamed()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"canary_del_{Guid.NewGuid():N}.docx");
            try
            {
                File.WriteAllText(tempFile, "CANARY_PAYLOAD");
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(tempFile);

                File.Delete(tempFile);

                var status = RansomwareCanaryService.EvaluateCanaryIntegrity(tempFile, baseline);
                Assert.Equal(RansomwareCanaryService.CanaryIntegrityStatus.DeletedOrRenamed, status);
            }
            finally { if (File.Exists(tempFile)) File.Delete(tempFile); }
        }

        [Fact]
        public void EvaluateCanaryIntegrity_FileRename_ReturnsDeletedOrRenamed()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"canary_ren_{Guid.NewGuid():N}.docx");
            string renamedFile = tempFile + ".locked";
            try
            {
                File.WriteAllText(tempFile, "CANARY_PAYLOAD");
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(tempFile);

                File.Move(tempFile, renamedFile);

                var status = RansomwareCanaryService.EvaluateCanaryIntegrity(tempFile, baseline);
                Assert.Equal(RansomwareCanaryService.CanaryIntegrityStatus.DeletedOrRenamed, status);
            }
            finally
            {
                if (File.Exists(tempFile)) File.Delete(tempFile);
                if (File.Exists(renamedFile)) File.Delete(renamedFile);
            }
        }

        [Fact]
        public void EvaluateCanaryIntegrity_ExclusivelyLockedFile_ReturnsLockedOrUnreadable()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"canary_lock_{Guid.NewGuid():N}.txt");
            try
            {
                File.WriteAllText(tempFile, $"{CANARY_HEADER}\nLOCK_TEST");
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(tempFile);

                using (var exclusive = new FileStream(tempFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    var status = RansomwareCanaryService.EvaluateCanaryIntegrity(tempFile, baseline);
                    Assert.Equal(RansomwareCanaryService.CanaryIntegrityStatus.LockedOrUnreadable, status);
                }
            }
            finally { if (File.Exists(tempFile)) File.Delete(tempFile); }
        }

        [Fact]
        public void FileSystemWatcher_MissedEventDuringDisabledWindow_ReconciliationDetectsModification()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"canary_fsw_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string canary = Path.Combine(tempDir, "canary_reconcile.docx");
            try
            {
                File.WriteAllText(canary, $"{CANARY_HEADER}\nBASELINE_DATA");
                var baseline = RansomwareCanaryService.ComputeCanaryBaseline(canary);

                using var fsw = new FileSystemWatcher(tempDir)
                {
                    InternalBufferSize = 65536,
                    EnableRaisingEvents = true
                };

                // Simulate buffer overflow / watcher restart downtime where live event is missed
                fsw.EnableRaisingEvents = false;
                File.WriteAllText(canary, "ENCRYPTED_DURING_OVERFLOW_WINDOW");
                fsw.EnableRaisingEvents = true;

                // Reconciliation after watcher restart catches the missed event deterministically
                var status = RansomwareCanaryService.EvaluateCanaryIntegrity(canary, baseline);
                Assert.NotEqual(RansomwareCanaryService.CanaryIntegrityStatus.Intact, status);
            }
            finally
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
            }
        }

        [Theory]
        [InlineData("searchindexer", @"C:\Windows\System32\SearchIndexer.exe")]
        [InlineData("SearchIndexer", @"C:\Windows\System32\SearchIndexer.exe")]
        [InlineData("msmpeng", @"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe")]
        [InlineData("explorer", @"C:\Windows\explorer.exe")]
        [InlineData("csrss", @"C:\Windows\System32\csrss.exe")]
        [InlineData("services", @"C:\Windows\System32\services.exe")]
        public void ClassifyAttribution_BenignWindowsProcesses_NotAttributedAndMarkedUnknown(string procName, string exePath)
        {
            var (displayPid, attributedName, status) = RansomwareCanaryService.ClassifyAttribution(4567, procName, exePath);

            Assert.Equal(0, displayPid);
            Assert.Equal("UNKNOWN", attributedName);
            Assert.Contains("Not Attributed", status);
        }

        [Theory]
        [InlineData(0, null)]
        [InlineData(4, "System")]
        [InlineData(-1, "")]
        public void ClassifyAttribution_UnknownOrSystemPid_DefaultsToUnknownWithoutInventingIdentity(int pid, string? procName)
        {
            var (displayPid, attributedName, status) = RansomwareCanaryService.ClassifyAttribution(pid, procName, null);

            Assert.Equal(0, displayPid);
            Assert.Equal("UNKNOWN", attributedName);
            Assert.Contains("UNKNOWN", status);
        }

        [Fact]
        public void ClassifyAttribution_ThirdPartyProcessHoldingHandle_ReportsSuspectedHolder()
        {
            var (displayPid, attributedName, status) = RansomwareCanaryService.ClassifyAttribution(9876, "suspicious_locker", @"C:\Temp\suspicious_locker.exe");

            Assert.Equal(9876, displayPid);
            Assert.Equal("suspicious_locker", attributedName);
            Assert.Equal("Suspected_Process_Holding_File_Handle", status);
        }
    }
}
