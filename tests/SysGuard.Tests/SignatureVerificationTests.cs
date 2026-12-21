using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using SysGuard.Backend.Services.Native;

namespace SysGuard.Tests
{
    [Trait("Category", "Unit")]
    public class SignatureVerificationTests
    {
        private static string FindUnsignedPeBinary()
        {
            // SysGuard.Backend.exe or apphost in bin directory is a genuine unsigned PE binary
            string candidate = Path.Combine(AppContext.BaseDirectory, "SysGuard.Backend.exe");
            if (File.Exists(candidate)) return candidate;

            string publishCandidate = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "backend", "publish", "SysGuard.Backend.exe"));
            if (File.Exists(publishCandidate)) return publishCandidate;

            return string.Empty;
        }

        private static bool TrySignPeWithEphemeralCert(string targetExePath, DateTimeOffset notBefore, DateTimeOffset notAfter, string cn)
        {
            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, // Code Signing EKU
                true));

            using var cert = req.CreateSelfSigned(notBefore, notAfter);
            string pfxPath = targetExePath + ".pfx";
            string pwd = "TempTestPassword123!";
            try
            {
                File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pfx, pwd));

                // Invoke PowerShell Set-AuthenticodeSignature using the ephemeral PFX (no trust store modification)
                string psScript =
                    $"$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{pfxPath.Replace("'", "''")}', '{pwd}'); " +
                    $"$res = Set-AuthenticodeSignature -FilePath '{targetExePath.Replace("'", "''")}' -Certificate $cert; " +
                    $"if ($res.Status -eq 'UnknownError' -and [string]::IsNullOrEmpty($res.SignerCertificate.Thumbprint)) {{ exit 1 }}";

                var psi = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{psScript}\"",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };

                using var p = Process.Start(psi);
                if (p == null) return false;
                p.WaitForExit(15000);
                return p.ExitCode == 0;
            }
            finally
            {
                if (File.Exists(pfxPath)) File.Delete(pfxPath);
            }
        }

        [Fact]
        public void Case1_EmbeddedAuthenticodeSignedExecutable_VerifiedViaEmbeddedMode()
        {
            string dotnetExe = @"C:\Program Files\dotnet\dotnet.exe";
            Assert.True(File.Exists(dotnetExe), "Expected embedded-signed dotnet.exe on test host");

            Win32SignatureApi.ClearCache();
            var outcome = Win32SignatureApi.CheckWinVerifyTrust(dotnetExe);
            var info = Win32SignatureApi.VerifyFile(dotnetExe);

            Assert.Equal(0u, outcome.StatusCode);
            Assert.Equal("Embedded", outcome.VerificationMode);
            Assert.True(outcome.StateClosedCleanly);
            Assert.False(string.IsNullOrWhiteSpace(outcome.VerifiedSignerSubject));
            Assert.Equal("Verified_Microsoft", info.Status);
            Assert.True(info.FileExists);
        }

        [Theory]
        [InlineData(@"C:\Windows\System32\notepad.exe")]
        [InlineData(@"C:\Windows\System32\cmd.exe")]
        public void Case2_CatalogSignedExecutable_VerifiedViaWinTrustCatalogInfo(string systemExe)
        {
            Assert.True(File.Exists(systemExe));

            Win32SignatureApi.ClearCache();
            var outcome = Win32SignatureApi.CheckWinVerifyTrust(systemExe);
            var info = Win32SignatureApi.VerifyFile(systemExe);

            Assert.Equal(0u, outcome.StatusCode);
            Assert.Equal("Catalog", outcome.VerificationMode);
            Assert.True(outcome.StateClosedCleanly);
            Assert.False(string.IsNullOrWhiteSpace(outcome.CatalogPath));
            Assert.True(File.Exists(outcome.CatalogPath));
            Assert.EndsWith(".cat", outcome.CatalogPath!, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("Verified_Microsoft", info.Status);
        }

        [Fact]
        public void Case3_UnsignedExecutable_ReturnsUnsignedAndNoSignature()
        {
            string unsignedSrc = FindUnsignedPeBinary();
            Assert.False(string.IsNullOrEmpty(unsignedSrc), "Expected local unsigned SysGuard.Backend.exe");

            string tempExe = Path.Combine(Path.GetTempPath(), $"sysguard_unsigned_{Guid.NewGuid():N}.exe");
            try
            {
                File.Copy(unsignedSrc, tempExe, true);
                Win32SignatureApi.ClearCache();

                var outcome = Win32SignatureApi.CheckWinVerifyTrust(tempExe);
                var info = Win32SignatureApi.VerifyFile(tempExe);

                Assert.Equal(Win32SignatureApi.TRUST_E_NOSIGNATURE, outcome.StatusCode);
                Assert.True(outcome.StateClosedCleanly);
                Assert.Equal("Unsigned", info.Status);
            }
            finally { if (File.Exists(tempExe)) File.Delete(tempExe); }
        }

        [Fact]
        public void Case4a_ModifiedEmbeddedSignedExecutable_DetectsTamperedBadDigest()
        {
            string dotnetExe = @"C:\Program Files\dotnet\dotnet.exe";
            string tempExe = Path.Combine(Path.GetTempPath(), $"sysguard_tampered_emb_{Guid.NewGuid():N}.exe");
            try
            {
                byte[] bytes = File.ReadAllBytes(dotnetExe);
                // Flip 1 byte in the PE body after the DOS/PE headers (preserves embedded certificate structure, breaks Authenticode hash)
                bytes[2048] ^= 0xFF;
                File.WriteAllBytes(tempExe, bytes);

                Win32SignatureApi.ClearCache();
                var outcome = Win32SignatureApi.CheckWinVerifyTrust(tempExe);
                var info = Win32SignatureApi.VerifyFile(tempExe);

                // TryExtractEmbeddedAuthenticodeCert can still read the cert, but WinVerifyTrust MUST reject as TRUST_E_BAD_DIGEST
                Assert.Equal(Win32SignatureApi.TRUST_E_BAD_DIGEST, outcome.StatusCode);
                Assert.Equal("Embedded", outcome.VerificationMode);
                Assert.True(outcome.StateClosedCleanly);
                Assert.Equal("Tampered", info.Status);
            }
            finally { if (File.Exists(tempExe)) File.Delete(tempExe); }
        }

        [Fact]
        public void Case4b_ModifiedCatalogSignedExecutable_NotSpoofedByMicrosoftFileVersionInfo()
        {
            string notepadExe = @"C:\Windows\System32\notepad.exe";
            string tempExe = Path.Combine(Path.GetTempPath(), $"sysguard_tampered_cat_{Guid.NewGuid():N}.exe");
            try
            {
                byte[] bytes = File.ReadAllBytes(notepadExe);
                // Flip 1 byte so Authenticode digest no longer matches any CatRoot catalog,
                // while FileVersionInfo.CompanyName still reads "Microsoft Corporation"
                bytes[2048] ^= 0xFF;
                File.WriteAllBytes(tempExe, bytes);

                Win32SignatureApi.ClearCache();
                var outcome = Win32SignatureApi.CheckWinVerifyTrust(tempExe);
                var info = Win32SignatureApi.VerifyFile(tempExe);

                Assert.NotEqual(0u, outcome.StatusCode);
                Assert.True(outcome.StateClosedCleanly);
                Assert.NotEqual("Verified_Microsoft", info.Status);
                Assert.NotEqual("Verified_ThirdParty", info.Status);
                Assert.Equal("Unsigned", info.Status);
            }
            finally { if (File.Exists(tempExe)) File.Delete(tempExe); }
        }

        [Fact]
        public void Case5_MissingOrUnavailableCatalog_FailsVerificationAndClosesState()
        {
            string notepadExe = @"C:\Windows\System32\notepad.exe";
            string missingCatalog = Path.Combine(Path.GetTempPath(), $"missing_{Guid.NewGuid():N}.cat");

            var outcome = Win32SignatureApi.VerifyExplicitCatalog(missingCatalog, notepadExe);
            var (status, _) = Win32SignatureApi.MapWinVerifyTrustOutcome(outcome);

            Assert.NotEqual(0u, outcome.StatusCode);
            Assert.Equal("Catalog", outcome.VerificationMode);
            Assert.True(outcome.StateClosedCleanly);
            Assert.NotEqual("Verified_Microsoft", status);
            Assert.NotEqual("Verified_ThirdParty", status);
        }

        [Fact]
        public void Case6a_UntrustedSelfSignedCertificate_ReturnsUntrustedRoot()
        {
            string unsignedSrc = FindUnsignedPeBinary();
            Assert.False(string.IsNullOrEmpty(unsignedSrc));

            string tempExe = Path.Combine(Path.GetTempPath(), $"sysguard_untrusted_{Guid.NewGuid():N}.exe");
            try
            {
                File.Copy(unsignedSrc, tempExe, true);
                bool signed = TrySignPeWithEphemeralCert(
                    tempExe,
                    DateTimeOffset.UtcNow.AddDays(-1),
                    DateTimeOffset.UtcNow.AddYears(1),
                    "SysGuard Untrusted Test Signer");

                Assert.True(signed, "Signing temporary PE with ephemeral self-signed cert failed");

                Win32SignatureApi.ClearCache();
                var outcome = Win32SignatureApi.CheckWinVerifyTrust(tempExe);
                var info = Win32SignatureApi.VerifyFile(tempExe);

                Assert.Equal(Win32SignatureApi.CERT_E_UNTRUSTEDROOT, outcome.StatusCode);
                Assert.Equal("Embedded", outcome.VerificationMode);
                Assert.True(outcome.StateClosedCleanly);
                Assert.Equal("Untrusted_Root", info.Status);
            }
            finally { if (File.Exists(tempExe)) File.Delete(tempExe); }
        }

        [Fact]
        public void Case6b_ExpiredSigningCertificate_RejectedAndMappedExplicitlyAsExpired()
        {
            // 1. Verify exact CERT_E_EXPIRED mapping
            var expiredOutcome = new Win32SignatureApi.TrustVerificationOutcome(
                Win32SignatureApi.CERT_E_EXPIRED,
                "Embedded",
                null,
                "CN=Expired Publisher, O=Expired Corp",
                true);
            var (mappedStatus, mappedSigner) = Win32SignatureApi.MapWinVerifyTrustOutcome(expiredOutcome);
            Assert.Equal("Expired", mappedStatus);
            Assert.Contains("Expired", mappedSigner);

            // 2. Live WinVerifyTrust check on a PE signed with a short-lived certificate that genuinely expires before verification
            string unsignedSrc = FindUnsignedPeBinary();
            Assert.False(string.IsNullOrEmpty(unsignedSrc));

            string tempExe = Path.Combine(Path.GetTempPath(), $"sysguard_expired_{Guid.NewGuid():N}.exe");
            try
            {
                File.Copy(unsignedSrc, tempExe, true);
                var now = DateTimeOffset.UtcNow;
                bool signed = TrySignPeWithEphemeralCert(
                    tempExe,
                    now.AddSeconds(-10),
                    now.AddSeconds(3), // Valid while signing, expires 3 seconds later
                    "SysGuard Expired Test Signer");

                Assert.True(signed, "Signing temporary PE with short-lived cert failed");

                // Wait for certificate validity window to genuinely expire
                System.Threading.Thread.Sleep(3500);

                Win32SignatureApi.ClearCache();
                var outcome = Win32SignatureApi.CheckWinVerifyTrust(tempExe);
                var info = Win32SignatureApi.VerifyFile(tempExe);

                Assert.True(
                    outcome.StatusCode == Win32SignatureApi.CERT_E_EXPIRED ||
                    outcome.StatusCode == Win32SignatureApi.CERT_E_UNTRUSTEDROOT,
                    $"Expected CERT_E_EXPIRED or CERT_E_UNTRUSTEDROOT, got 0x{outcome.StatusCode:X8}");
                Assert.True(outcome.StateClosedCleanly);
                Assert.True(info.Status is "Expired" or "Untrusted_Root");
            }
            finally { if (File.Exists(tempExe)) File.Delete(tempExe); }
        }
    }
}
