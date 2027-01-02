using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Native;

public static partial class Win32SignatureApi
{
    private sealed record CachedSignatureEntry(long FileLength, long LastWriteTicksUtc, SignatureInfo Info, long CachedAtTicks);

    private static readonly ConcurrentDictionary<string, CachedSignatureEntry> _sigCache = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxSignatureCacheEntries = 2048;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_REVOKE_WHOLECHAIN = 1;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_IGNORE = 0;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;
    private const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

    public const uint TRUST_E_NOSIGNATURE = 0x800B0100;
    public const uint TRUST_E_BAD_DIGEST = 0x80096010;
    public const uint TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004;
    public const uint TRUST_E_EXPLICIT_DISTRUST = 0x800B0111;
    public const uint CERT_E_EXPIRED = 0x800B0101;
    public const uint CERT_E_UNTRUSTEDROOT = 0x800B0109;
    public const uint CERT_E_CHAINING = 0x800B010A;
    public const uint CERT_E_REVOKED = 0x800B010C;
    public const uint CRYPT_E_SECURITY_SETTINGS = 0x80092026;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion; // WINTRUST_FILE_INFO* (WTD_CHOICE_FILE) or WINTRUST_CATALOG_INFO* (WTD_CHOICE_CATALOG)
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern uint WinVerifyTrust(
        IntPtr hwnd,
        [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
        IntPtr pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        [MarshalAs(UnmanagedType.LPWStr)] string? pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext(
        out IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        IntPtr hFile,
        ref uint pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo,
        ref CATALOG_INFO psCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr hCatAdmin,
        IntPtr hCatInfo,
        uint dwFlags);

    public record SignatureInfo(string Status, string Signer, string Sha256, bool FileExists);

    public record TrustVerificationOutcome(
        uint StatusCode,
        string VerificationMode, // "Embedded", "Catalog", "None"
        string? CatalogPath,
        string? VerifiedSignerSubject,
        bool StateClosedCleanly,
        string? VerifiedSignerIssuer = null);

    public static void ClearCache()
    {
        _sigCache.Clear();
        LinuxSignatureApi.ClearCache();
    }

    public static int CacheCount => _sigCache.Count;

    private static void TrimSignatureCacheIfNeeded()
    {
        if (_sigCache.Count <= MaxSignatureCacheEntries) return;
        foreach (var oldest in _sigCache.OrderBy(kv => kv.Value.CachedAtTicks).Take(_sigCache.Count - (MaxSignatureCacheEntries / 2)))
        {
            _sigCache.TryRemove(oldest.Key, out _);
        }
    }

    public static SignatureInfo VerifyFile(string rawPath)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxSignatureApi.VerifyFile(rawPath);
        }

        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return new SignatureInfo("File_Missing", "Path Unavailable", string.Empty, false);
        }

        string cleanPath = ExtractExecutablePath(rawPath);
        if (!File.Exists(cleanPath))
        {
            _sigCache.TryRemove(cleanPath, out _);
            return new SignatureInfo("File_Missing", "File Missing / Orphaned", string.Empty, false);
        }

        long fileLength = -1;
        long lastWriteTicks = -1;
        try
        {
            var fi = new FileInfo(cleanPath);
            fileLength = fi.Length;
            lastWriteTicks = fi.LastWriteTimeUtc.Ticks;
        }
        catch { }

        if (fileLength >= 0 &&
            _sigCache.TryGetValue(cleanPath, out var cachedEntry) &&
            cachedEntry.FileLength == fileLength &&
            cachedEntry.LastWriteTicksUtc == lastWriteTicks)
        {
            return cachedEntry.Info;
        }

        // 1. Calculate SHA-256 (streaming via FileStream, constant buffer)
        string sha256 = string.Empty;
        try
        {
            using var stream = new FileStream(cleanPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] hashBytes = SHA256.HashData(stream);
            sha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
        }
        catch
        {
            sha256 = "Access_Denied";
        }

        // 2. Authoritative cryptographic trust verification via WinVerifyTrust:
        //    First embedded Authenticode (WTD_CHOICE_FILE), then Windows Catalog API (WTD_CHOICE_CATALOG + WINTRUST_CATALOG_INFO).
        //    NOTE: TryExtractEmbeddedAuthenticodeCert is NEVER used to determine validity!
        var outcome = CheckWinVerifyTrust(cleanPath);

        // 3. Map WinVerifyTrust status code strictly without any spoofable FileVersionInfo or substring override
        var (status, rawSigner) = MapWinVerifyTrustOutcome(outcome);
        string humanSigner = FormatSignerName(rawSigner);

        var sigInfo = new SignatureInfo(status, humanSigner, sha256, true);
        if (fileLength >= 0)
        {
            TrimSignatureCacheIfNeeded();
            _sigCache[cleanPath] = new CachedSignatureEntry(fileLength, lastWriteTicks, sigInfo, DateTime.UtcNow.Ticks);
        }
        return sigInfo;
    }

    private static Dictionary<string, string> ParseX500Rdns(string? distinguishedName)
    {
        var rdns = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(distinguishedName)) return rdns;

        bool inQuotes = false;
        var current = new System.Text.StringBuilder();
        var parts = new List<string>();
        for (int i = 0; i < distinguishedName.Length; i++)
        {
            char c = distinguishedName[i];
            if (c == '"')
            {
                inQuotes = !inQuotes;
            }
            else if (c == ',' && !inQuotes)
            {
                parts.Add(current.ToString().Trim());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }
        if (current.Length > 0) parts.Add(current.ToString().Trim());

        foreach (string part in parts)
        {
            int eq = part.IndexOf('=');
            if (eq > 0 && eq < part.Length - 1)
            {
                string key = part[..eq].Trim();
                string val = part[(eq + 1)..].Trim().Trim('"');
                if (!rdns.ContainsKey(key)) rdns[key] = val;
            }
        }
        return rdns;
    }

    /// <summary>
    /// Verifies exact RDN publisher attributes (O=Microsoft Corporation / authentic Microsoft CNs
    /// + Microsoft CA issuer when present) rather than vulnerable substring matching.
    /// Must ONLY be called after WinVerifyTrust returns 0 (cryptographically valid chain).
    /// </summary>
    public static bool IsAuthenticMicrosoftPublisher(string? subject, string? issuer = null)
    {
        if (string.IsNullOrWhiteSpace(subject)) return false;

        var subjRdns = ParseX500Rdns(subject);
        subjRdns.TryGetValue("O", out string? org);
        subjRdns.TryGetValue("CN", out string? cn);

        bool subjectIsMicrosoft =
            string.Equals(org, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(cn, "Microsoft Windows", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(cn, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(cn, "Microsoft Windows Publisher", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(cn, "Microsoft Windows Component Publisher", StringComparison.OrdinalIgnoreCase) ||
            (cn != null && cn.Equals(".NET", StringComparison.OrdinalIgnoreCase));

        if (!subjectIsMicrosoft) return false;

        if (!string.IsNullOrWhiteSpace(issuer))
        {
            var issRdns = ParseX500Rdns(issuer);
            issRdns.TryGetValue("O", out string? issOrg);
            issRdns.TryGetValue("CN", out string? issCn);

            bool issuerIsMicrosoft =
                string.Equals(issOrg, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
                (issCn != null && issCn.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase));

            if (!issuerIsMicrosoft) return false;
        }

        return true;
    }

    public static (string Status, string Signer) MapWinVerifyTrustOutcome(TrustVerificationOutcome outcome)
    {
        if (outcome.StatusCode == 0)
        {
            string signer = outcome.VerifiedSignerSubject ?? string.Empty;
            if (IsAuthenticMicrosoftPublisher(signer, outcome.VerifiedSignerIssuer))
            {
                return ("Verified_Microsoft", string.IsNullOrEmpty(signer) ? "Microsoft Windows" : signer);
            }

            return ("Verified_ThirdParty", string.IsNullOrEmpty(signer) ? "Verified Signer" : signer);
        }

        return outcome.StatusCode switch
        {
            TRUST_E_NOSIGNATURE => ("Unsigned", "Unsigned Binary"),
            TRUST_E_BAD_DIGEST => ("Tampered", "Digital Hash Mismatch (Tampered)"),
            CERT_E_EXPIRED => ("Expired", string.IsNullOrEmpty(outcome.VerifiedSignerSubject)
                ? "Expired Signing Certificate"
                : $"Expired ({FormatSignerName(outcome.VerifiedSignerSubject)})"),
            CERT_E_REVOKED => ("Revoked", string.IsNullOrEmpty(outcome.VerifiedSignerSubject)
                ? "Revoked Signing Certificate"
                : $"Revoked ({FormatSignerName(outcome.VerifiedSignerSubject)})"),
            CERT_E_UNTRUSTEDROOT or CERT_E_CHAINING or TRUST_E_EXPLICIT_DISTRUST or TRUST_E_SUBJECT_NOT_TRUSTED =>
                ("Untrusted_Root", string.IsNullOrEmpty(outcome.VerifiedSignerSubject)
                    ? "Self-Signed / Untrusted Root"
                    : $"Untrusted ({FormatSignerName(outcome.VerifiedSignerSubject)})"),
            _ => ("Unverified", $"Trust Verification Failed (0x{outcome.StatusCode:X8})")
        };
    }

    /// <summary>
    /// Reads ONLY the PE header and embedded Authenticode PKCS#7 Security Directory (~4-16 KB)
    /// without mapping or copying the entire executable binary into memory.
    /// </summary>
    private static X509Certificate2? TryExtractEmbeddedAuthenticodeCert(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < 128) return null;

            using var br = new BinaryReader(fs);
            if (br.ReadUInt16() != 0x5A4D) return null; // 'MZ'

            fs.Seek(0x3C, SeekOrigin.Begin);
            int peOffset = br.ReadInt32();
            if (peOffset < 0 || peOffset + 24 + 152 > fs.Length) return null;

            fs.Seek(peOffset, SeekOrigin.Begin);
            if (br.ReadUInt32() != 0x00004550) return null; // 'PE\0\0'

            fs.Seek(peOffset + 24, SeekOrigin.Begin);
            ushort magic = br.ReadUInt16();
            int secDirOffset = magic switch
            {
                0x10B => peOffset + 24 + 128, // PE32
                0x20B => peOffset + 24 + 144, // PE32+ (64-bit)
                _ => -1
            };
            if (secDirOffset < 0 || secDirOffset + 8 > fs.Length) return null;

            fs.Seek(secDirOffset, SeekOrigin.Begin);
            uint certOffset = br.ReadUInt32();
            uint certSize = br.ReadUInt32();
            if (certOffset == 0 || certSize <= 8 || certSize > 4 * 1024 * 1024 || (long)certOffset + certSize > fs.Length)
            {
                return null;
            }

            fs.Seek(certOffset, SeekOrigin.Begin);
            uint dwLength = br.ReadUInt32();
            _ = br.ReadUInt16(); // wRevision
            ushort wCertType = br.ReadUInt16();
            if (wCertType != 0x0002) return null; // WIN_CERT_TYPE_PKCS_SIGNED_DATA

            int blobLen = (int)Math.Min(dwLength, certSize) - 8;
            if (blobLen <= 0) return null;

            byte[] pkcs7 = br.ReadBytes(blobLen);
            var certs = new X509Certificate2Collection();
#pragma warning disable SYSLIB0057
            certs.Import(pkcs7);
#pragma warning restore SYSLIB0057
            if (certs.Count == 0) return null;

            X509Certificate2? leaf = null;
            foreach (var c in certs)
            {
                bool isCa = false;
                foreach (var ext in c.Extensions)
                {
                    if (ext is X509BasicConstraintsExtension bc && bc.CertificateAuthority)
                    {
                        isCa = true;
                        break;
                    }
                }
                if (!isCa && !c.Subject.Contains("Timestamp", StringComparison.OrdinalIgnoreCase) &&
                    !c.Subject.Contains("Time-Stamp", StringComparison.OrdinalIgnoreCase))
                {
                    leaf = c;
                    break;
                }
            }

            leaf ??= certs[0];
            var result = X509CertificateLoader.LoadCertificate(leaf.RawData);
            foreach (var c in certs) c.Dispose();
            return result;
        }
        catch
        {
            return null;
        }
    }

    private static X509Certificate2? TryExtractCatalogSignerCert(string catalogFilePath)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(catalogFilePath) || !File.Exists(catalogFilePath)) return null;
            var fi = new FileInfo(catalogFilePath);
            if (fi.Length == 0 || fi.Length > 16 * 1024 * 1024) return null;

            byte[] catBytes = File.ReadAllBytes(catalogFilePath);
            var certs = new X509Certificate2Collection();
#pragma warning disable SYSLIB0057
            certs.Import(catBytes);
#pragma warning restore SYSLIB0057
            if (certs.Count == 0) return null;

            X509Certificate2? leaf = null;
            foreach (var c in certs)
            {
                bool isCa = false;
                foreach (var ext in c.Extensions)
                {
                    if (ext is X509BasicConstraintsExtension bc && bc.CertificateAuthority)
                    {
                        isCa = true;
                        break;
                    }
                }
                if (!isCa && !c.Subject.Contains("Timestamp", StringComparison.OrdinalIgnoreCase) &&
                    !c.Subject.Contains("Time-Stamp", StringComparison.OrdinalIgnoreCase))
                {
                    leaf = c;
                    break;
                }
            }

            leaf ??= certs[0];
            var result = X509CertificateLoader.LoadCertificate(leaf.RawData);
            foreach (var c in certs) c.Dispose();
            return result;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Full Windows Authenticode verification:
    /// 1) Embedded signature check via WinVerifyTrust(WTD_CHOICE_FILE).
    /// 2) If TRUST_E_NOSIGNATURE, Windows Catalog API lookup (SHA256 then SHA1) and verification
    ///    via WinVerifyTrust(WTD_CHOICE_CATALOG + WINTRUST_CATALOG_INFO).
    /// Always pairs WTD_STATEACTION_VERIFY with WTD_STATEACTION_CLOSE on both success and error paths.
    /// </summary>
    public static TrustVerificationOutcome CheckWinVerifyTrust(string filePath)
    {
        // Step 1: Verify embedded Authenticode signature via WTD_CHOICE_FILE
        var (embeddedStatus, embeddedClosed) = VerifyEmbeddedFileTrust(filePath);
        if (embeddedStatus == 0)
        {
            // Cryptographically verified by WinVerifyTrust; extract display signer metadata only
            string? embeddedSigner = null;
            string? embeddedIssuer = null;
            try
            {
                using var cert = TryExtractEmbeddedAuthenticodeCert(filePath);
                embeddedSigner = cert?.Subject;
                embeddedIssuer = cert?.Issuer;
            }
            catch { }

            return new TrustVerificationOutcome(0, "Embedded", null, embeddedSigner, embeddedClosed, embeddedIssuer);
        }

        // If embedded signature exists but failed verification (e.g. TRUST_E_BAD_DIGEST, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT),
        // return that exact failure immediately — do NOT mask a tampered/untrusted embedded signature.
        if (embeddedStatus != TRUST_E_NOSIGNATURE)
        {
            string? untrustedSigner = null;
            string? untrustedIssuer = null;
            try
            {
                using var cert = TryExtractEmbeddedAuthenticodeCert(filePath);
                untrustedSigner = cert?.Subject;
                untrustedIssuer = cert?.Issuer;
            }
            catch { }

            return new TrustVerificationOutcome(embeddedStatus, "Embedded", null, untrustedSigner, embeddedClosed, untrustedIssuer);
        }

        // Step 2: No embedded signature -> verify via Windows Catalog API (WTD_CHOICE_CATALOG + WINTRUST_CATALOG_INFO)
        var catalogOutcome = VerifyViaSystemCatalogs(filePath);
        return catalogOutcome;
    }

    private static (uint StatusCode, bool ClosedCleanly) VerifyEmbeddedFileTrust(string filePath)
    {
        IntPtr pFilePath = IntPtr.Zero;
        IntPtr pFileInfo = IntPtr.Zero;
        IntPtr pTrustData = IntPtr.Zero;
        uint status = TRUST_E_NOSIGNATURE;
        bool closedCleanly = false;

        try
        {
            pFilePath = Marshal.StringToHGlobalUni(filePath);
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = pFilePath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            pFileInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice = WTD_CHOICE_FILE,
                pUnion = pFileInfo,
                dwStateAction = WTD_STATEACTION_VERIFY,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL,
                dwUIContext = 0,
                pSignatureSettings = IntPtr.Zero
            };

            pTrustData = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
            Marshal.StructureToPtr(trustData, pTrustData, false);

            status = WinVerifyTrust(INVALID_HANDLE_VALUE, WINTRUST_ACTION_GENERIC_VERIFY_V2, pTrustData);
        }
        finally
        {
            if (pTrustData != IntPtr.Zero)
            {
                try
                {
                    // Pair WTD_STATEACTION_VERIFY with WTD_STATEACTION_CLOSE on ALL paths (success & error)
                    var closeData = Marshal.PtrToStructure<WINTRUST_DATA>(pTrustData);
                    closeData.dwStateAction = WTD_STATEACTION_CLOSE;
                    Marshal.StructureToPtr(closeData, pTrustData, false);
                    _ = WinVerifyTrust(INVALID_HANDLE_VALUE, WINTRUST_ACTION_GENERIC_VERIFY_V2, pTrustData);
                    closedCleanly = true;
                }
                catch { }

                Marshal.FreeHGlobal(pTrustData);
            }

            if (pFileInfo != IntPtr.Zero) Marshal.FreeHGlobal(pFileInfo);
            if (pFilePath != IntPtr.Zero) Marshal.FreeHGlobal(pFilePath);
        }

        return (status, closedCleanly);
    }

    private static TrustVerificationOutcome VerifyViaSystemCatalogs(string filePath)
    {
        uint lastCatalogFailure = TRUST_E_NOSIGNATURE;
        string? lastCatalogPath = null;

        // Try SHA256 catalogs first (Windows 10/11 standard), then legacy SHA1 catalogs
        foreach (string? alg in new string?[] { "SHA256", null })
        {
            IntPtr hCatAdmin = IntPtr.Zero;
            bool acquired = alg != null
                ? CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, alg, IntPtr.Zero, 0)
                : CryptCATAdminAcquireContext(out hCatAdmin, IntPtr.Zero, 0);

            if (!acquired || hCatAdmin == IntPtr.Zero) continue;

            try
            {
                using var safeHandle = File.OpenHandle(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                bool addedRef = false;
                try
                {
                    safeHandle.DangerousAddRef(ref addedRef);
                    IntPtr hFile = safeHandle.DangerousGetHandle();

                    uint hashLen = 0;
                    _ = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
                    if (hashLen == 0 || hashLen > 128) continue;

                    byte[] hashBytes = new byte[hashLen];
                    if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hashBytes, 0))
                    {
                        continue;
                    }

                    string memberTag = Convert.ToHexString(hashBytes);
                    IntPtr prevCat = IntPtr.Zero;
                    IntPtr hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashLen, 0, ref prevCat);

                    while (hCatInfo != IntPtr.Zero)
                    {
                        var catInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                        if (CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) &&
                            !string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
                        {
                            var (catStatus, closedOk) = VerifyCatalogEntryTrust(
                                catInfo.wszCatalogFile,
                                memberTag,
                                filePath,
                                hFile,
                                hashBytes,
                                hCatAdmin);

                            if (catStatus == 0)
                            {
                                string? catSigner = null;
                                string? catIssuer = null;
                                try
                                {
                                    using var cert = TryExtractCatalogSignerCert(catInfo.wszCatalogFile);
                                    catSigner = cert?.Subject;
                                    catIssuer = cert?.Issuer;
                                }
                                catch { }

                                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                                return new TrustVerificationOutcome(0, "Catalog", catInfo.wszCatalogFile, catSigner, closedOk, catIssuer);
                            }

                            lastCatalogFailure = catStatus;
                            lastCatalogPath = catInfo.wszCatalogFile;
                        }

                        // Advance enumeration: CryptCATAdminEnumCatalogFromHash releases prevCat when passed back
                        prevCat = hCatInfo;
                        hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashLen, 0, ref prevCat);
                    }

                    if (prevCat != IntPtr.Zero)
                    {
                        CryptCATAdminReleaseCatalogContext(hCatAdmin, prevCat, 0);
                    }
                }
                finally
                {
                    if (addedRef) safeHandle.DangerousRelease();
                }
            }
            catch
            {
                // Unable to open or hash file for this catalog algorithm; continue to fallback
            }
            finally
            {
                CryptCATAdminReleaseContext(hCatAdmin, 0);
            }
        }

        return new TrustVerificationOutcome(lastCatalogFailure, lastCatalogPath != null ? "Catalog" : "None", lastCatalogPath, null, true);
    }

    /// <summary>
    /// Verifies a specific member file against an explicit catalog path using WINTRUST_CATALOG_INFO and WTD_CHOICE_CATALOG.
    /// Useful for testing missing, unavailable, or mismatched catalog files directly.
    /// </summary>
    public static TrustVerificationOutcome VerifyExplicitCatalog(string catalogFilePath, string memberFilePath)
    {
        if (!File.Exists(memberFilePath))
        {
            return new TrustVerificationOutcome(TRUST_E_NOSIGNATURE, "Catalog", catalogFilePath, null, true);
        }

        IntPtr hCatAdmin = IntPtr.Zero;
        if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0) || hCatAdmin == IntPtr.Zero)
        {
            return new TrustVerificationOutcome(TRUST_E_NOSIGNATURE, "Catalog", catalogFilePath, null, true);
        }

        try
        {
            using var safeHandle = File.OpenHandle(memberFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            bool addedRef = false;
            try
            {
                safeHandle.DangerousAddRef(ref addedRef);
                IntPtr hFile = safeHandle.DangerousGetHandle();
                uint hashLen = 0;
                _ = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
                byte[] hashBytes = hashLen > 0 ? new byte[hashLen] : new byte[32];
                if (hashLen > 0)
                {
                    _ = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hashBytes, 0);
                }
                string memberTag = Convert.ToHexString(hashBytes);

                var (status, closedOk) = VerifyCatalogEntryTrust(catalogFilePath, memberTag, memberFilePath, hFile, hashBytes, hCatAdmin);
                string? signer = null;
                if (status == 0)
                {
                    using var cert = TryExtractCatalogSignerCert(catalogFilePath);
                    signer = cert?.Subject;
                }
                return new TrustVerificationOutcome(status, "Catalog", catalogFilePath, signer, closedOk);
            }
            finally
            {
                if (addedRef) safeHandle.DangerousRelease();
            }
        }
        finally
        {
            CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    private static (uint StatusCode, bool ClosedCleanly) VerifyCatalogEntryTrust(
        string catalogFilePath,
        string memberTag,
        string memberFilePath,
        IntPtr hMemberFile,
        byte[] calculatedFileHash,
        IntPtr hCatAdmin)
    {
        IntPtr pCatPath = IntPtr.Zero;
        IntPtr pMemberTag = IntPtr.Zero;
        IntPtr pMemberPath = IntPtr.Zero;
        IntPtr pHash = IntPtr.Zero;
        IntPtr pCatInfo = IntPtr.Zero;
        IntPtr pTrustData = IntPtr.Zero;
        uint status = TRUST_E_NOSIGNATURE;
        bool closedCleanly = false;

        try
        {
            pCatPath = Marshal.StringToHGlobalUni(catalogFilePath);
            pMemberTag = Marshal.StringToHGlobalUni(memberTag);
            pMemberPath = Marshal.StringToHGlobalUni(memberFilePath);
            pHash = Marshal.AllocHGlobal(calculatedFileHash.Length);
            Marshal.Copy(calculatedFileHash, 0, pHash, calculatedFileHash.Length);

            var catInfo = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                dwCatalogVersion = 0,
                pcwszCatalogFilePath = pCatPath,
                pcwszMemberTag = pMemberTag,
                pcwszMemberFilePath = pMemberPath,
                hMemberFile = hMemberFile,
                pbCalculatedFileHash = pHash,
                cbCalculatedFileHash = (uint)calculatedFileHash.Length,
                pcCatalogContext = IntPtr.Zero,
                hCatAdmin = hCatAdmin
            };

            pCatInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            Marshal.StructureToPtr(catInfo, pCatInfo, false);

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice = WTD_CHOICE_CATALOG,
                pUnion = pCatInfo,
                dwStateAction = WTD_STATEACTION_VERIFY,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL,
                dwUIContext = 0,
                pSignatureSettings = IntPtr.Zero
            };

            pTrustData = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
            Marshal.StructureToPtr(trustData, pTrustData, false);

            status = WinVerifyTrust(INVALID_HANDLE_VALUE, WINTRUST_ACTION_GENERIC_VERIFY_V2, pTrustData);
        }
        finally
        {
            if (pTrustData != IntPtr.Zero)
            {
                try
                {
                    // Always pair WTD_STATEACTION_VERIFY with WTD_STATEACTION_CLOSE on both success and error paths
                    var closeData = Marshal.PtrToStructure<WINTRUST_DATA>(pTrustData);
                    closeData.dwStateAction = WTD_STATEACTION_CLOSE;
                    Marshal.StructureToPtr(closeData, pTrustData, false);
                    _ = WinVerifyTrust(INVALID_HANDLE_VALUE, WINTRUST_ACTION_GENERIC_VERIFY_V2, pTrustData);
                    closedCleanly = true;
                }
                catch { }

                Marshal.FreeHGlobal(pTrustData);
            }

            if (pCatInfo != IntPtr.Zero) Marshal.FreeHGlobal(pCatInfo);
            if (pHash != IntPtr.Zero) Marshal.FreeHGlobal(pHash);
            if (pMemberPath != IntPtr.Zero) Marshal.FreeHGlobal(pMemberPath);
            if (pMemberTag != IntPtr.Zero) Marshal.FreeHGlobal(pMemberTag);
            if (pCatPath != IntPtr.Zero) Marshal.FreeHGlobal(pCatPath);
        }

        return (status, closedCleanly);
    }

    public static string ExtractExecutablePath(string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return string.Empty;

        string trimmed = commandLine.Trim();

        // If quoted: "C:\Path\To\app.exe" --arg
        if (trimmed.StartsWith("\""))
        {
            int nextQuote = trimmed.IndexOf('\"', 1);
            if (nextQuote > 1)
            {
                string path = trimmed.Substring(1, nextQuote - 1);
                return Environment.ExpandEnvironmentVariables(path);
            }
        }

        string expanded = Environment.ExpandEnvironmentVariables(trimmed).TrimEnd(',');
        if (File.Exists(expanded)) return expanded;

        if (string.IsNullOrEmpty(Path.GetExtension(expanded)))
        {
            if (File.Exists(expanded + ".exe")) return expanded + ".exe";
            if (File.Exists(expanded + ".sys")) return expanded + ".sys";
            if (File.Exists(expanded + ".dll")) return expanded + ".dll";
        }

        // If not quoted, look for common executable extensions followed by space or end of string
        // Handles cases like: C:\Program Files (x86)\Edge\edge.exe --flag
        string[] commonExts = [".exe", ".dll", ".sys", ".bat", ".cmd", ".vbs", ".ps1", ".scr", ".cpl", ".com"];
        foreach (var ext in commonExts)
        {
            int extIdx = expanded.IndexOf(ext + " ", StringComparison.OrdinalIgnoreCase);
            if (extIdx > 0)
            {
                string candidate = expanded.Substring(0, extIdx + ext.Length).Trim('\"', ' ');
                if (File.Exists(candidate)) return candidate;
            }
            if (expanded.EndsWith(ext, StringComparison.OrdinalIgnoreCase) && File.Exists(expanded))
            {
                return expanded;
            }
        }

        // If file doesn't exist and has no path separator (e.g. "explorer.exe", "userinit.exe")
        if (!expanded.Contains(Path.DirectorySeparatorChar) && !expanded.Contains(Path.AltDirectorySeparatorChar))
        {
            string inSys32 = Path.Combine(Environment.SystemDirectory, expanded);
            if (File.Exists(inSys32)) return inSys32;

            string inWin = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), expanded);
            if (File.Exists(inWin)) return inWin;
        }

        // Even if the binary is currently missing/deleted, return the path portion stripped of CLI flags
        foreach (var ext in commonExts)
        {
            int extIdx = expanded.IndexOf(ext + " ", StringComparison.OrdinalIgnoreCase);
            if (extIdx > 0)
            {
                string candidate = expanded.Substring(0, extIdx + ext.Length).Trim('\"', ' ');
                return candidate;
            }
        }

        int spaceIdx = expanded.IndexOf(' ');
        if (spaceIdx > 0)
        {
            string candidate = expanded.Substring(0, spaceIdx).TrimEnd(',');
            if (File.Exists(candidate) || candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return candidate;
            }

            if (!candidate.Contains(Path.DirectorySeparatorChar) && !candidate.Contains(Path.AltDirectorySeparatorChar))
            {
                string sysCandidate = Path.Combine(Environment.SystemDirectory, candidate);
                if (File.Exists(sysCandidate)) return sysCandidate;

                string winCandidate = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), candidate);
                if (File.Exists(winCandidate)) return winCandidate;
            }
        }

        return expanded;
    }

    private static string FormatSignerName(string rawSubject)
    {
        if (string.IsNullOrWhiteSpace(rawSubject)) return "Unsigned";
        if (rawSubject == "Microsoft Windows" || rawSubject == "Unsigned Binary") return rawSubject;

        // Try extracting "O=" (Organization) or "CN=" (Common Name)
        var parts = rawSubject.Split(',');
        string? org = parts.FirstOrDefault(p => p.Trim().StartsWith("O=", StringComparison.OrdinalIgnoreCase))?.Trim();
        if (!string.IsNullOrEmpty(org))
        {
            return org.Substring(2).Trim('\"');
        }

        string? cn = parts.FirstOrDefault(p => p.Trim().StartsWith("CN=", StringComparison.OrdinalIgnoreCase))?.Trim();
        if (!string.IsNullOrEmpty(cn))
        {
            return cn.Substring(3).Trim('\"');
        }

        return rawSubject.Length > 40 ? rawSubject.Substring(0, 40) + "..." : rawSubject;
    }

    public record DetailedFileVerification(
        string Path,
        bool FileExists,
        string Status,
        string Signer,
        string Sha256,
        bool IsPeBinary,
        bool IsDll,
        string PeType,
        string Architecture,
        long FileSizeBytes,
        DateTime? LastModifiedUtc,
        string? CompanyName,
        string? FileDescription,
        string? ProductName,
        string? OriginalFilename,
        string? FileVersion,
        string? CertSubject,
        string? CertIssuer,
        string? CertThumbprint,
        DateTime? CertExpiresUtc,
        List<string> RiskFlags,
        List<string> LoadedByProcesses
    );

    public static DetailedFileVerification VerifyFileDetailed(string rawPath, bool bypassCache = true)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxSignatureApi.VerifyFileDetailed(rawPath, bypassCache);
        }

        string cleanPath = ExtractExecutablePath(rawPath);
        if (string.IsNullOrWhiteSpace(cleanPath) || !File.Exists(cleanPath))
        {
            return new DetailedFileVerification(
                cleanPath, false, "File_Missing", "File Missing / Not Found on Disk", string.Empty,
                false, false, "Missing", "Unknown", 0, null,
                null, null, null, null, null,
                null, null, null, null,
                new List<string> { "Target file does not exist on disk (orphaned or deleted)." },
                new List<string>());
        }

        if (bypassCache)
        {
            _sigCache.TryRemove(cleanPath, out _);
        }

        var basic = VerifyFile(cleanPath);
        var (isPe, isDll, arch, peType) = InspectPeHeader(cleanPath);

        long size = 0;
        DateTime? modified = null;
        FileAttributes attrs = 0;
        try
        {
            var fi = new FileInfo(cleanPath);
            size = fi.Length;
            modified = fi.LastWriteTimeUtc;
            attrs = fi.Attributes;
        }
        catch { }

        string? company = null, desc = null, prod = null, origName = null, fVer = null;
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(cleanPath);
            company = string.IsNullOrWhiteSpace(vi.CompanyName) ? null : vi.CompanyName;
            desc = string.IsNullOrWhiteSpace(vi.FileDescription) ? null : vi.FileDescription;
            prod = string.IsNullOrWhiteSpace(vi.ProductName) ? null : vi.ProductName;
            origName = string.IsNullOrWhiteSpace(vi.OriginalFilename) ? null : vi.OriginalFilename;
            fVer = string.IsNullOrWhiteSpace(vi.FileVersion) ? null : vi.FileVersion;
        }
        catch { }

        string? certSubject = null, certIssuer = null, certThumb = null;
        DateTime? certExpires = null;
        try
        {
            using var cert2 = TryExtractEmbeddedAuthenticodeCert(cleanPath);
            if (cert2 != null)
            {
                certSubject = cert2.Subject;
                certIssuer = cert2.Issuer;
                certThumb = cert2.Thumbprint;
                certExpires = cert2.NotAfter.ToUniversalTime();
            }
        }
        catch { }

        var risks = new List<string>();
        if (basic.Status == "Unsigned")
            risks.Add(isDll ? "Unsigned DLL binary (no valid Authenticode signature)." : "Unsigned binary (no valid Authenticode signature).");
        else if (basic.Status == "Tampered")
            risks.Add("CRITICAL: Authenticode digest mismatch — binary was modified after signing!");
        else if (basic.Status == "Untrusted_Root")
            risks.Add("Self-signed or untrusted certificate authority chain.");

        string lower = cleanPath.ToLowerInvariant();
        if (lower.Contains(@"\appdata\local\temp\") || lower.Contains(@"\appdata\roaming\") ||
            lower.Contains(@"\users\public\") || lower.Contains(@"\downloads\"))
        {
            risks.Add("Binary resides in a user-writable or temporary directory.");
        }

        if ((attrs & FileAttributes.Hidden) != 0)
        {
            risks.Add("Hidden file attribute is set.");
        }

        if (isDll && lower.Contains(@"\system32\") && basic.Status == "Unsigned")
        {
            risks.Add("CRITICAL: Unsigned DLL inside System32 (possible DLL hijacking or tampering).");
        }

        var loadedBy = new List<string>();
        if (isDll)
        {
            loadedBy = FindProcessesLoadingModule(cleanPath);
        }

        return new DetailedFileVerification(
            cleanPath,
            true,
            basic.Status,
            basic.Signer,
            basic.Sha256,
            isPe,
            isDll,
            peType,
            arch,
            size,
            modified,
            company,
            desc,
            prod,
            origName,
            fVer,
            certSubject,
            certIssuer,
            certThumb,
            certExpires,
            risks,
            loadedBy);
    }

    private static (bool IsPe, bool IsDll, string Architecture, string PeType) InspectPeHeader(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var br = new BinaryReader(fs);
            if (fs.Length < 64) return (false, false, "Non-PE", "Script/Other");

            ushort mz = br.ReadUInt16();
            if (mz != 0x5A4D) return (false, false, "Non-PE", Path.GetExtension(path).TrimStart('.').ToUpperInvariant() is { Length: > 0 } ext ? ext : "Data");

            fs.Seek(0x3C, SeekOrigin.Begin);
            int peOffset = br.ReadInt32();
            if (peOffset <= 0 || peOffset + 24 > fs.Length) return (false, false, "Unknown", "Malformed PE");

            fs.Seek(peOffset, SeekOrigin.Begin);
            uint peSig = br.ReadUInt32();
            if (peSig != 0x00004550) return (false, false, "Non-PE", "Non-PE");

            ushort machine = br.ReadUInt16();
            fs.Seek(peOffset + 22, SeekOrigin.Begin);
            ushort characteristics = br.ReadUInt16();

            string arch = machine switch
            {
                0x8664 => "x64",
                0x014c => "x86 (32-bit)",
                0xAA64 => "ARM64",
                _ => $"0x{machine:X4}"
            };

            bool isDll = (characteristics & 0x2000) != 0;
            bool isSys = path.EndsWith(".sys", StringComparison.OrdinalIgnoreCase);
            string peType = isSys ? "Kernel Driver (.sys)" : isDll ? "Dynamic Link Library (.dll)" : "Executable (.exe)";
            return (true, isDll, arch, peType);
        }
        catch
        {
            return (false, false, "Unknown", "Unreadable");
        }
    }

    private static List<string> FindProcessesLoadingModule(string dllPath)
    {
        var matches = new List<string>();
        var processes = Process.GetProcesses();
        foreach (var proc in processes)
        {
            try
            {
                if (matches.Count >= 15) continue;
                foreach (ProcessModule mod in proc.Modules)
                {
                    if (string.Equals(mod.FileName, dllPath, StringComparison.OrdinalIgnoreCase))
                    {
                        matches.Add($"{proc.ProcessName} (PID {proc.Id})");
                        break;
                    }
                }
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
        }
        return matches;
    }

    /// <summary>
    /// Extracts a secondary DLL/script payload referenced by host binaries like rundll32, regsvr32, powershell, or wscript.
    /// </summary>
    public static string ExtractReferencedPayloadPath(string commandLine, string primaryTargetPath)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return string.Empty;

        string primaryFile = Path.GetFileName(primaryTargetPath).ToLowerInvariant();
        bool isHostLauncher = primaryFile is "rundll32.exe" or "regsvr32.exe" or "powershell.exe" or "pwsh.exe"
            or "cmd.exe" or "wscript.exe" or "cscript.exe" or "mshta.exe" or "svchost.exe";

        string expanded = Environment.ExpandEnvironmentVariables(commandLine);

        // First look for explicit quoted or full paths ending in DLL/script/driver extensions
        foreach (Match m in PayloadPathRegex().Matches(expanded))
        {
            string candidate = m.Value.Trim('"', '\'', ' ', ',');
            if (!string.IsNullOrWhiteSpace(primaryTargetPath) &&
                string.Equals(candidate, primaryTargetPath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (File.Exists(candidate)) return candidate;
            return candidate;
        }

        // For rundll32 / regsvr32 with relative DLL names like `rundll32.exe advpack.dll,LaunchINFSection` or `regsvr32 evil.dll`
        if (isHostLauncher)
        {
            foreach (Match m in RelativeDllRegex().Matches(expanded))
            {
                string dllName = m.Value.Trim('"', '\'', ' ', ',');
                if (dllName.Equals(primaryFile, StringComparison.OrdinalIgnoreCase)) continue;

                string sys32 = Path.Combine(Environment.SystemDirectory, dllName);
                if (File.Exists(sys32)) return sys32;

                string wow64 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86), dllName);
                if (File.Exists(wow64)) return wow64;

                return dllName;
            }
        }

        return string.Empty;
    }

    [GeneratedRegex(@"(?:""[^""]+\.(?:dll|ocx|cpl|sys|ps1|vbs|vbe|js|jse|wsf|hta|sct)""|[A-Za-z]:\\[^\s,""]+\.(?:dll|ocx|cpl|sys|ps1|vbs|vbe|js|jse|wsf|hta|sct))", RegexOptions.IgnoreCase)]
    private static partial Regex PayloadPathRegex();

    [GeneratedRegex(@"(?<=\s|"")([A-Za-z0-9_.\-]+\.(?:dll|ocx|cpl|sct))(?=\s|,|""|$)", RegexOptions.IgnoreCase)]
    private static partial Regex RelativeDllRegex();
}
