using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using SysGuard.Backend.Controllers;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Forensics;

/// <summary>
/// Provides authenticated AES-256-GCM encryption at rest for Vault media artifacts
/// (screenshots, webcam frames, ambient audio recordings) and sensitive incident metadata.
///
/// Key storage uses Windows DPAPI (DataProtectionScope.CurrentUser) with strict NTFS DACLs.
/// Threat-model boundary: protects against unauthorized Windows user accounts and offline disk
/// theft, but does NOT protect against same-user malware or a compromised Local Administrator.
/// </summary>
public static class EvidenceEncryptionService
{
    private static readonly byte[] MagicHeader = "SGENC1"u8.ToArray(); // 6 bytes
    private const int NonceSize = 12;
    private const int TagSize = 16;

    public static VaultController.KeyLifecycleState CurrentKeyLifecycle { get; private set; } = VaultController.KeyLifecycleState.Loaded;
    public static string KeyErrorMessage { get; private set; } = string.Empty;

    private static readonly byte[] MediaMasterKey = InitializeMediaMasterKey();

    private static byte[] InitializeMediaMasterKey()
    {
        string secDir = PlatformPaths.GetSecurityDirectory();
        Win32SecurityApi.SecureVaultDirectory(secDir);
        string keyPath = Path.Combine(secDir, "vault_media.key");

        byte[] key = VaultController.LoadOrCreateDpapiKey(keyPath, out var state, out var err);
        CurrentKeyLifecycle = state;
        KeyErrorMessage = err;

        if (File.Exists(keyPath))
        {
            if (OperatingSystem.IsWindows())
            {
                ApplyStrictKeyFileDacl(keyPath);
            }
            else if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                LinuxSecurityApi.SecureSensitiveFile(keyPath);
            }
        }

        return key;
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ApplyStrictKeyFileDacl(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            var fileSec = new FileSecurity();
            fileSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var currentUser = WindowsIdentity.GetCurrent().User;

            fileSec.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileSec.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
            if (currentUser != null && !currentUser.Equals(systemSid) && !currentUser.Equals(adminSid))
            {
                fileSec.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
            }

            fileInfo.SetAccessControl(fileSec);
        }
        catch { }
    }

    public static bool IsEncryptedEnvelope(ReadOnlySpan<byte> data)
    {
        return data.Length >= MagicHeader.Length + NonceSize + TagSize &&
               data[..MagicHeader.Length].SequenceEqual(MagicHeader);
    }

    public static bool IsEncryptedFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < MagicHeader.Length + NonceSize + TagSize) return false;
            byte[] header = new byte[MagicHeader.Length];
            int read = fs.Read(header, 0, header.Length);
            return read == MagicHeader.Length && header.AsSpan().SequenceEqual(MagicHeader);
        }
        catch
        {
            return false;
        }
    }

    public static byte[] EncryptBytes(byte[] plaintext, string incidentId, string artifactType, byte[]? overrideKey = null)
    {
        byte[] key = overrideKey ?? MediaMasterKey;
        if (key == null || key.Length != 32)
        {
            throw new CryptographicException("Vault media encryption key is unavailable or invalid.");
        }

        byte[] nonce = new byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSize];
        byte[] aad = Encoding.UTF8.GetBytes($"{incidentId}|{artifactType}");

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

        byte[] output = new byte[MagicHeader.Length + NonceSize + TagSize + ciphertext.Length];
        Buffer.BlockCopy(MagicHeader, 0, output, 0, MagicHeader.Length);
        Buffer.BlockCopy(nonce, 0, output, MagicHeader.Length, NonceSize);
        Buffer.BlockCopy(tag, 0, output, MagicHeader.Length + NonceSize, TagSize);
        Buffer.BlockCopy(ciphertext, 0, output, MagicHeader.Length + NonceSize + TagSize, ciphertext.Length);
        return output;
    }

    public static byte[] DecryptBytes(byte[] envelope, string incidentId, string artifactType, byte[]? overrideKey = null)
    {
        byte[] key = overrideKey ?? MediaMasterKey;
        if (key == null || key.Length != 32)
        {
            throw new CryptographicException("Vault media encryption key is unavailable or invalid.");
        }

        if (!IsEncryptedEnvelope(envelope))
        {
            throw new CryptographicException("Input is not a valid SGENC1 encrypted evidence envelope.");
        }

        ReadOnlySpan<byte> span = envelope;
        ReadOnlySpan<byte> nonce = span.Slice(MagicHeader.Length, NonceSize);
        ReadOnlySpan<byte> tag = span.Slice(MagicHeader.Length + NonceSize, TagSize);
        ReadOnlySpan<byte> ciphertext = span.Slice(MagicHeader.Length + NonceSize + TagSize);

        byte[] plaintext = new byte[ciphertext.Length];
        byte[] aad = Encoding.UTF8.GetBytes($"{incidentId}|{artifactType}");

        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
        return plaintext;
    }

    public static void EncryptBytesToFile(byte[] plaintext, string destinationPath, string incidentId, string artifactType, byte[]? overrideKey = null)
    {
        byte[] encrypted = EncryptBytes(plaintext, incidentId, artifactType, overrideKey);
        string? dir = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = destinationPath + ".tmp";
        File.WriteAllBytes(tempPath, encrypted);
        File.Move(tempPath, destinationPath, overwrite: true);
    }

    /// <summary>
    /// Reads an evidence file from disk, transparently decrypting SGENC1 AES-256-GCM envelopes.
    /// Legacy pre-Phase-2 unencrypted files are returned as-is when allowLegacyPlaintext is true.
    /// </summary>
    public static byte[] ReadArtifactPlaintextBytes(
        string filePath,
        string incidentId,
        string artifactType,
        out bool wasEncrypted,
        byte[]? overrideKey = null,
        bool allowLegacyPlaintext = true)
    {
        byte[] raw = File.ReadAllBytes(filePath);
        if (IsEncryptedEnvelope(raw))
        {
            wasEncrypted = true;
            return DecryptBytes(raw, incidentId, artifactType, overrideKey);
        }

        if (!allowLegacyPlaintext)
        {
            throw new CryptographicException($"Evidence file '{Path.GetFileName(filePath)}' is not encrypted.");
        }

        wasEncrypted = false;
        return raw;
    }

    public static string EncryptString(string plaintext, string incidentId, string artifactType, byte[]? overrideKey = null)
    {
        byte[] raw = Encoding.UTF8.GetBytes(plaintext);
        byte[] encrypted = EncryptBytes(raw, incidentId, artifactType, overrideKey);
        return Convert.ToBase64String(encrypted);
    }

    public static string DecryptString(string base64Envelope, string incidentId, string artifactType, byte[]? overrideKey = null)
    {
        byte[] envelope = Convert.FromBase64String(base64Envelope);
        byte[] plaintext = DecryptBytes(envelope, incidentId, artifactType, overrideKey);
        return Encoding.UTF8.GetString(plaintext);
    }

    /// <summary>
    /// Computes SHA-256 over the decrypted plaintext content of an artifact.
    /// Fails cleanly if AES-GCM tag or AAD validation detects tampering or file swapping.
    /// </summary>
    public static (bool Success, string Sha256OrError, bool WasEncrypted) ComputeArtifactPlaintextSha256(
        string filePath,
        string incidentId,
        string artifactType,
        byte[]? overrideKey = null)
    {
        try
        {
            if (!File.Exists(filePath))
            {
                return (false, "FILE_NOT_FOUND", false);
            }

            byte[] plaintext = ReadArtifactPlaintextBytes(filePath, incidentId, artifactType, out bool wasEncrypted, overrideKey);
            string hash = Convert.ToHexString(SHA256.HashData(plaintext)).ToLowerInvariant();
            return (true, hash, wasEncrypted);
        }
        catch (CryptographicException ex)
        {
            return (false, $"DECRYPTION_AUTH_FAILED: {ex.Message}", true);
        }
        catch (Exception ex)
        {
            return (false, $"HASH_ERROR: {ex.Message}", false);
        }
    }
}
