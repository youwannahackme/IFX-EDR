using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using SysGuard.Backend.Controllers;

namespace SysGuard.Backend.Services.Native.Linux;

/// <summary>
/// Linux host security primitives:
/// - POSIX 0700/0600 directory &amp; keyfile isolation (UnixFileMode)
/// - Process hardening via prctl(PR_SET_DUMPABLE, 0)
/// - Privilege &amp; Linux capability detection (geteuid / CapEff)
/// - Machine+UID-bound AES-256-GCM key protection envelope (SGLK1) with fail-closed semantics
/// - Kernel /proc/net/tcp &amp; /proc/net/tcp6 loopback peer UID verification
/// </summary>
public static class LinuxSecurityApi
{
    private const int PR_SET_DUMPABLE = 4;
    private static readonly byte[] LinuxKeyMagic = "SGLK1"u8.ToArray(); // 5 bytes
    private const int NonceSize = 12;
    private const int TagSize = 16;

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint NativeGetEuid();

    [DllImport("libc", EntryPoint = "prctl", SetLastError = true)]
    private static extern int NativePrctl(int option, ulong arg2, ulong arg3, ulong arg4, ulong arg5);

    public static uint GetEffectiveUid()
    {
        if (!OperatingSystem.IsLinux()) return 0;
        try
        {
            return NativeGetEuid();
        }
        catch
        {
            return 0;
        }
    }

    public static bool IsElevatedOrCapable(out string privilegeSummary)
    {
        if (!OperatingSystem.IsLinux())
        {
            privilegeSummary = "Non-Linux";
            return false;
        }

        uint euid = GetEffectiveUid();
        if (euid == 0)
        {
            privilegeSummary = "ROOT (UID 0 — Full /proc, Memory, Firewall & Persistence Control)";
            return true;
        }

        ulong capEff = ReadSelfEffectiveCapabilities();
        // CAP_DAC_READ_SEARCH (bit 2), CAP_NET_ADMIN (bit 12), CAP_SYS_PTRACE (bit 19)
        bool hasPtrace = (capEff & (1UL << 19)) != 0;
        bool hasNetAdmin = (capEff & (1UL << 12)) != 0;
        bool hasDacRead = (capEff & (1UL << 2)) != 0;

        if (hasPtrace || hasNetAdmin || hasDacRead)
        {
            var caps = new List<string>();
            if (hasPtrace) caps.Add("CAP_SYS_PTRACE");
            if (hasNetAdmin) caps.Add("CAP_NET_ADMIN");
            if (hasDacRead) caps.Add("CAP_DAC_READ_SEARCH");
            privilegeSummary = $"CAPABILITY-ELEVATED (UID {euid}: {string.Join(", ", caps)})";
            return true;
        }

        privilegeSummary = $"STANDARD USER (UID {euid} — Run with sudo or grant CAP_SYS_PTRACE/CAP_NET_ADMIN for full inspection/firewall control)";
        return false;
    }

    private static ulong ReadSelfEffectiveCapabilities()
    {
        try
        {
            if (!File.Exists("/proc/self/status")) return 0;
            foreach (var line in File.ReadLines("/proc/self/status"))
            {
                if (line.StartsWith("CapEff:", StringComparison.Ordinal))
                {
                    string hex = line["CapEff:".Length..].Trim();
                    if (ulong.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong val))
                        return val;
                }
            }
        }
        catch { }
        return 0;
    }

    public static bool EnableDebugPrivileges()
    {
        bool elevated = IsElevatedOrCapable(out string summary);
        Console.WriteLine($"[Security] Linux privilege context: {summary}");
        return elevated;
    }

    /// <summary>
    /// Linux user-mode anti-tamper equivalent of Win32DaclApi.ProtectCurrentProcess():
    /// Marks the process non-dumpable (PR_SET_DUMPABLE = 0) so non-root same-user processes
    /// cannot attach via ptrace or read /proc/self/mem.
    /// </summary>
    public static bool ProtectCurrentProcess()
    {
        if (!OperatingSystem.IsLinux()) return false;
        try
        {
            int rc = NativePrctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            if (rc == 0)
            {
                return true;
            }
            Console.WriteLine($"[AntiTamper] prctl(PR_SET_DUMPABLE, 0) returned {rc} (errno {Marshal.GetLastPInvokeError()}).");
            return false;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[AntiTamper] Linux prctl warning: {ex.Message}");
            return false;
        }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static bool SecureVaultDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath)) return false;
        try
        {
            if (!Directory.Exists(directoryPath))
            {
                Directory.CreateDirectory(directoryPath);
            }

            File.SetUnixFileMode(
                directoryPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SysGuard POSIX] Notice securing '{directoryPath}': {ex.Message}");
            return false;
        }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static bool SecureSensitiveFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return false;
        try
        {
            File.SetUnixFileMode(filePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SysGuard POSIX] Notice securing file '{filePath}': {ex.Message}");
            return false;
        }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static bool VerifyDirectoryIsolation(string directoryPath, out string details)
    {
        details = string.Empty;
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
        {
            details = "Directory does not exist.";
            return false;
        }

        try
        {
            UnixFileMode mode = File.GetUnixFileMode(directoryPath);
            const UnixFileMode forbidden =
                UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

            if ((mode & forbidden) != 0)
            {
                details = $"Directory POSIX mode '{mode}' allows group or world access (expected 0700).";
                return false;
            }

            details = "Verified isolated POSIX directory permissions (0700 — owner only).";
            return true;
        }
        catch (Exception ex)
        {
            details = $"POSIX permission verification failed: {ex.Message}";
            return false;
        }
    }

    /// <summary>
    /// Derives a 256-bit Key-Encryption-Key (KEK) bound to the Linux host's machine-id,
    /// active UID, key file purpose, and optional SYSGUARD_KEY_PASSPHRASE environment secret.
    /// </summary>
    public static byte[] DeriveHostKeyEncryptionKey(string machineId, uint uid, string keyContext, string? passphrase = null)
    {
        string ikmString = $"sysguard-linux-v1|{machineId.Trim()}|uid:{uid}|{passphrase ?? string.Empty}";
        byte[] ikm = Encoding.UTF8.GetBytes(ikmString);
        byte[] salt = SHA256.HashData(Encoding.UTF8.GetBytes($"SysGuard.Linux.KeySalt.{keyContext}"));
        byte[] info = Encoding.UTF8.GetBytes($"SysGuard.Linux.KEK.{keyContext}");
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, info);
    }

    public static string ReadMachineId()
    {
        foreach (string candidate in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
        {
            try
            {
                if (File.Exists(candidate))
                {
                    string content = File.ReadAllText(candidate).Trim();
                    if (!string.IsNullOrWhiteSpace(content)) return content;
                }
            }
            catch { }
        }

        // Fallback if container lacks /etc/machine-id
        return Environment.MachineName;
    }

    public static byte[] WrapKeyBytes(byte[] rawKey, byte[] kek, string keyContext)
    {
        byte[] nonce = new byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);
        byte[] ciphertext = new byte[rawKey.Length];
        byte[] tag = new byte[TagSize];
        byte[] aad = Encoding.UTF8.GetBytes(keyContext);

        using var aes = new AesGcm(kek, TagSize);
        aes.Encrypt(nonce, rawKey, ciphertext, tag, aad);

        byte[] output = new byte[LinuxKeyMagic.Length + NonceSize + TagSize + ciphertext.Length];
        Buffer.BlockCopy(LinuxKeyMagic, 0, output, 0, LinuxKeyMagic.Length);
        Buffer.BlockCopy(nonce, 0, output, LinuxKeyMagic.Length, NonceSize);
        Buffer.BlockCopy(tag, 0, output, LinuxKeyMagic.Length + NonceSize, TagSize);
        Buffer.BlockCopy(ciphertext, 0, output, LinuxKeyMagic.Length + NonceSize + TagSize, ciphertext.Length);
        return output;
    }

    public static byte[] UnwrapKeyBytes(byte[] envelope, byte[] kek, string keyContext)
    {
        if (envelope.Length < LinuxKeyMagic.Length + NonceSize + TagSize + 16 ||
            !envelope.AsSpan(0, LinuxKeyMagic.Length).SequenceEqual(LinuxKeyMagic))
        {
            throw new CryptographicException("Keyfile does not contain a valid SGLK1 Linux key envelope.");
        }

        ReadOnlySpan<byte> span = envelope;
        ReadOnlySpan<byte> nonce = span.Slice(LinuxKeyMagic.Length, NonceSize);
        ReadOnlySpan<byte> tag = span.Slice(LinuxKeyMagic.Length + NonceSize, TagSize);
        ReadOnlySpan<byte> ciphertext = span.Slice(LinuxKeyMagic.Length + NonceSize + TagSize);
        byte[] plaintext = new byte[ciphertext.Length];
        byte[] aad = Encoding.UTF8.GetBytes(keyContext);

        using var aes = new AesGcm(kek, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
        return plaintext;
    }

    /// <summary>
    /// Linux counterpart to DPAPI LoadOrCreateDpapiKey.
    /// Wraps 256-bit vault keys using AES-256-GCM bound to machine-id + effective UID (+ optional passphrase)
    /// and enforces strict 0600 POSIX permissions. Fails closed on tamper or user mismatch without overwriting.
    /// </summary>
    public static byte[] LoadOrCreateProtectedKey(
        string keyPath,
        out VaultController.KeyLifecycleState state,
        out string errorMessage,
        string? overrideMachineId = null,
        uint? overrideUid = null)
    {
        errorMessage = string.Empty;
        string keyContext = Path.GetFileName(keyPath);
        string machineId = overrideMachineId ?? ReadMachineId();
        uint uid = overrideUid ?? GetEffectiveUid();
        string? passphrase = Environment.GetEnvironmentVariable("SYSGUARD_KEY_PASSPHRASE");

        try
        {
            string? dir = Path.GetDirectoryName(keyPath);
            if (!string.IsNullOrEmpty(dir))
            {
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                {
                    SecureVaultDirectory(dir);
                }
            }

            byte[] kek = DeriveHostKeyEncryptionKey(machineId, uid, keyContext, passphrase);

            if (File.Exists(keyPath))
            {
                try
                {
                    byte[] enc = File.ReadAllBytes(keyPath);
                    byte[] decrypted = UnwrapKeyBytes(enc, kek, keyContext);
                    if (decrypted.Length < 16)
                    {
                        state = VaultController.KeyLifecycleState.CorruptOrUnavailable;
                        errorMessage = "Protected Linux keyfile decrypted to an unexpectedly short key (< 16 bytes).";
                        return Array.Empty<byte>();
                    }

                    state = VaultController.KeyLifecycleState.Loaded;
                    return decrypted;
                }
                catch (Exception ex)
                {
                    // Fail closed: NEVER overwrite an existing keyfile
                    state = VaultController.KeyLifecycleState.CorruptOrUnavailable;
                    errorMessage = $"Linux keyfile decryption failed: {ex.Message}. Running under different UID/host or keyfile is corrupted.";
                    return Array.Empty<byte>();
                }
            }

            // Genesis installation: create new 256-bit key wrapped with host+UID KEK
            byte[] rawKey = new byte[32];
            RandomNumberGenerator.Fill(rawKey);
            byte[] wrapped = WrapKeyBytes(rawKey, kek, keyContext);
            File.WriteAllBytes(keyPath, wrapped);
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                SecureSensitiveFile(keyPath);
            }

            state = VaultController.KeyLifecycleState.GenesisCreated;
            return rawKey;
        }
        catch (Exception ex)
        {
            state = VaultController.KeyLifecycleState.CorruptOrUnavailable;
            errorMessage = $"Linux key storage unavailable: {ex.Message}";
            return Array.Empty<byte>();
        }
    }

    /// <summary>
    /// Verifies that the local loopback TCP client socket connected to Kestrel belongs to
    /// the same Linux effective UID as SysGuard by inspecting /proc/net/tcp and /proc/net/tcp6.
    /// </summary>
    public static (bool Verified, string Reason) VerifyLoopbackPeerMatchesCurrentUser(HttpContext ctx)
    {
        try
        {
            var remoteIp = ctx.Connection.RemoteIpAddress;
            var localIp = ctx.Connection.LocalIpAddress;
            int remotePort = ctx.Connection.RemotePort;
            int localPort = ctx.Connection.LocalPort;

            if (remoteIp == null || localIp == null || remotePort <= 0 || localPort <= 0)
            {
                return (false, "Loopback TCP endpoint metadata unavailable.");
            }

            IPAddress rIp = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
            IPAddress lIp = localIp.IsIPv4MappedToIPv6 ? localIp.MapToIPv4() : localIp;

            bool found = false;
            uint peerUid = uint.MaxValue;
            ulong inode = 0;

            if (rIp.AddressFamily == AddressFamily.InterNetwork && lIp.AddressFamily == AddressFamily.InterNetwork)
            {
                if (File.Exists("/proc/net/tcp"))
                {
                    found = TryFindSocketOwnerUidFromProcNetTcp(
                        File.ReadLines("/proc/net/tcp"),
                        rIp, remotePort, lIp, localPort,
                        isIpv6: false,
                        out peerUid,
                        out inode);
                }
            }
            else if (rIp.AddressFamily == AddressFamily.InterNetworkV6 && lIp.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (File.Exists("/proc/net/tcp6"))
                {
                    found = TryFindSocketOwnerUidFromProcNetTcp(
                        File.ReadLines("/proc/net/tcp6"),
                        rIp, remotePort, lIp, localPort,
                        isIpv6: true,
                        out peerUid,
                        out inode);
                }
            }

            if (!found)
            {
                return (false, $"Unable to resolve kernel socket owner UID for loopback peer {remoteIp}:{remotePort}.");
            }

            uint currentUid = GetEffectiveUid();
            if (peerUid != currentUid)
            {
                return (false, $"Loopback peer socket (UID {peerUid}, inode {inode}) belongs to a different Linux user account (expected UID {currentUid}).");
            }

            return (true, $"Verified same Linux UID {currentUid} (socket inode {inode}).");
        }
        catch (Exception ex)
        {
            return (false, $"Linux peer identity check error: {ex.Message}");
        }
    }

    /// <summary>
    /// Pure parser for /proc/net/tcp and /proc/net/tcp6 to locate the client-side socket entry
    /// matching local=(clientIp:clientPort) and remote=(serverIp:serverPort), returning its kernel UID and inode.
    /// </summary>
    public static bool TryFindSocketOwnerUidFromProcNetTcp(
        IEnumerable<string> lines,
        IPAddress clientIp,
        int clientPort,
        IPAddress serverIp,
        int serverPort,
        bool isIpv6,
        out uint ownerUid,
        out ulong inode)
    {
        ownerUid = uint.MaxValue;
        inode = 0;

        string targetLocalHex = FormatProcNetEndpoint(clientIp, clientPort, isIpv6);
        string targetRemoteHex = FormatProcNetEndpoint(serverIp, serverPort, isIpv6);

        bool firstLine = true;
        foreach (string rawLine in lines)
        {
            if (firstLine)
            {
                firstLine = false;
                if (rawLine.Contains("local_address", StringComparison.OrdinalIgnoreCase)) continue;
            }

            string[] parts = rawLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            // Columns: sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
            if (parts.Length < 10) continue;

            if (parts[1].Equals(targetLocalHex, StringComparison.OrdinalIgnoreCase) &&
                parts[2].Equals(targetRemoteHex, StringComparison.OrdinalIgnoreCase))
            {
                if (uint.TryParse(parts[7], NumberStyles.Integer, CultureInfo.InvariantCulture, out uint uid))
                {
                    ulong.TryParse(parts[9], NumberStyles.Integer, CultureInfo.InvariantCulture, out inode);
                    ownerUid = uid;
                    return true;
                }
            }
        }

        return false;
    }

    public static string FormatProcNetEndpoint(IPAddress ip, int port, bool isIpv6)
    {
        byte[] bytes = ip.GetAddressBytes();
        if (!isIpv6)
        {
            // Linux /proc/net/tcp stores IPv4 addresses as a 32-bit little-endian hex integer on x86_64/arm64
            uint val = BitConverter.ToUInt32(bytes, 0);
            return $"{val:X8}:{port:X4}";
        }

        // Linux /proc/net/tcp6 stores IPv6 as four 32-bit host-endian words
        var sb = new StringBuilder(38);
        for (int word = 0; word < 4; word++)
        {
            uint w = BitConverter.ToUInt32(bytes, word * 4);
            sb.Append(w.ToString("X8", CultureInfo.InvariantCulture));
        }
        sb.Append(':');
        sb.Append(port.ToString("X4", CultureInfo.InvariantCulture));
        return sb.ToString();
    }
}
