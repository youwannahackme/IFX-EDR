using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.AspNetCore.Http;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Security
{
    public static class LocalApiSecurityManager
    {
        public static string CurrentSessionToken { get; private set; } = string.Empty;

        private static readonly ConcurrentDictionary<string, DateTime> _wsTickets = new(StringComparer.Ordinal);
        private static readonly TimeSpan DefaultWsTicketTtl = TimeSpan.FromSeconds(30);

        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_CONNECTIONS = 4;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;
            public uint remoteAddr;
            public uint remotePort;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] localAddr;
            public uint localScopeId;
            public uint localPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] remoteAddr;
            public uint remoteScopeId;
            public uint remotePort;
            public uint state;
            public uint owningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int pdwSize,
            bool bOrder,
            int ulAf,
            int tableClass,
            uint reserved = 0);

        static LocalApiSecurityManager()
        {
            InitializeToken();
        }

        public static void InitializeToken()
        {
            byte[] bytes = new byte[32];
            RandomNumberGenerator.Fill(bytes);
            CurrentSessionToken = Convert.ToHexString(bytes).ToLowerInvariant();
            _wsTickets.Clear();

            try
            {
                string secDir = PlatformPaths.GetSecurityDirectory();
                Directory.CreateDirectory(secDir);
                Win32SecurityApi.SecureVaultDirectory(secDir);

                string tokenPath = Path.Combine(secDir, "session.token");
                File.WriteAllText(tokenPath, CurrentSessionToken);

                if (OperatingSystem.IsWindows())
                {
                    ApplyWindowsTokenFileDacl(tokenPath);
                }
                else if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                {
                    LinuxSecurityApi.SecureSensitiveFile(tokenPath);
                }
            }
            catch { }
        }

        [SupportedOSPlatform("windows")]
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void ApplyWindowsTokenFileDacl(string tokenPath)
        {
            try
            {
                var fileInfo = new FileInfo(tokenPath);
                var fileSecurity = new FileSecurity();
                fileSecurity.SetAccessRuleProtection(true, false); // Strip inherited permissive permissions

                var currentUser = WindowsIdentity.GetCurrent().User;
                if (currentUser != null)
                {
                    fileSecurity.AddAccessRule(new FileSystemAccessRule(
                        currentUser,
                        FileSystemRights.FullControl,
                        AccessControlType.Allow));
                }

                var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                fileSecurity.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                fileSecurity.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));

                fileInfo.SetAccessControl(fileSecurity);
            }
            catch { }
        }

        public static bool ValidateToken(string? providedToken)
        {
            if (string.IsNullOrWhiteSpace(providedToken) || string.IsNullOrWhiteSpace(CurrentSessionToken))
            {
                return false;
            }

            // Constant-time comparison to prevent timing side-channels
            byte[] a = System.Text.Encoding.UTF8.GetBytes(providedToken);
            byte[] b = System.Text.Encoding.UTF8.GetBytes(CurrentSessionToken);
            return CryptographicOperations.FixedTimeEquals(a, b);
        }

        /// <summary>
        /// Issues a short-lived, single-use random WebSocket upgrade ticket so the long-lived
        /// session bearer token is never placed in WebSocket URLs or server diagnostic logs.
        /// </summary>
        public static string IssueWebSocketTicket(TimeSpan? ttl = null)
        {
            PruneExpiredWsTickets();
            byte[] bytes = new byte[32];
            RandomNumberGenerator.Fill(bytes);
            string ticket = Convert.ToHexString(bytes).ToLowerInvariant();
            _wsTickets[ticket] = DateTime.UtcNow.Add(ttl ?? DefaultWsTicketTtl);
            return ticket;
        }

        /// <summary>
        /// Atomically consumes a single-use WebSocket ticket. Replay or expiration fails closed.
        /// </summary>
        public static bool TryConsumeWebSocketTicket(string? ticket)
        {
            if (string.IsNullOrWhiteSpace(ticket)) return false;
            PruneExpiredWsTickets();

            if (_wsTickets.TryRemove(ticket.Trim(), out DateTime expiresAtUtc))
            {
                return expiresAtUtc >= DateTime.UtcNow;
            }

            return false;
        }

        private static void PruneExpiredWsTickets()
        {
            DateTime now = DateTime.UtcNow;
            foreach (var kvp in _wsTickets)
            {
                if (kvp.Value < now)
                {
                    _wsTickets.TryRemove(kvp.Key, out _);
                }
            }
        }

        public static bool IsAllowedLocalOrigin(string? originOrReferer)
        {
            if (string.IsNullOrWhiteSpace(originOrReferer)) return false;
            if (!Uri.TryCreate(originOrReferer, UriKind.Absolute, out var uri)) return false;

            if (!uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
                return false;

            bool isLocalHost = uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                               uri.Host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase);

            return isLocalHost && (uri.Port == 5050 || uri.Port == 5173);
        }

        /// <summary>
        /// Authorizes all /api/* endpoints (including sensitive GET endpoints for Vault media, Settings,
        /// Processes, Network, Persistence, Spyware, and PersonalDefense).
        /// </summary>
        public static (bool Allowed, int StatusCode, string ErrorCode, string Message) AuthorizeApiRequest(
            PathString path,
            string method,
            string? providedToken)
        {
            if (!path.StartsWithSegments("/api"))
            {
                return (true, StatusCodes.Status200OK, string.Empty, string.Empty);
            }

            // CORS preflight must pass to CorsMiddleware
            if (HttpMethods.IsOptions(method))
            {
                return (true, StatusCodes.Status200OK, string.Empty, string.Empty);
            }

            // Bootstrap endpoints enforce their own OS-backed peer identity + browser metadata checks
            if (path.Equals("/api/auth/token", StringComparison.OrdinalIgnoreCase) ||
                path.Equals("/api/auth/session", StringComparison.OrdinalIgnoreCase))
            {
                return (true, StatusCodes.Status200OK, string.Empty, string.Empty);
            }

            if (!ValidateToken(providedToken))
            {
                return (
                    false,
                    StatusCodes.Status401Unauthorized,
                    "UNAUTHORIZED_LOCAL_ACCESS",
                    "Valid X-SysGuard-Token header required for all SysGuard API endpoints.");
            }

            return (true, StatusCodes.Status200OK, string.Empty, string.Empty);
        }

        /// <summary>
        /// Authorizes session bootstrap requests using:
        /// 1. Loopback remote address enforcement.
        /// 2. OS-backed kernel TCP table PID -> Windows TokenUser SID verification matching SysGuard's user SID.
        /// 3. Strict browser same-origin Fetch Metadata (Sec-Fetch-Site: same-origin), allowed localhost Origin/Referer,
        ///    and explicit SPA header (X-SysGuard-Client: web-ui) to reject originless & cross-site requests.
        /// </summary>
        public static (bool Allowed, int StatusCode, string Reason) AuthorizeTokenBootstrap(
            HttpContext ctx,
            Func<HttpContext, (bool Verified, string Reason)>? peerVerifier = null)
        {
            var remoteIp = ctx.Connection.RemoteIpAddress;
            if (remoteIp == null || !IPAddress.IsLoopback(remoteIp))
            {
                return (false, StatusCodes.Status403Forbidden, "Non-loopback bootstrap request rejected.");
            }

            // 1. Strict Browser Fetch Metadata check — reject originless requests AND cross-site/same-site/none
            string? secFetchSite = ctx.Request.Headers["Sec-Fetch-Site"].FirstOrDefault();
            if (string.IsNullOrWhiteSpace(secFetchSite) ||
                !secFetchSite.Equals("same-origin", StringComparison.OrdinalIgnoreCase))
            {
                return (false, StatusCodes.Status403Forbidden, "Missing or non-same-origin Sec-Fetch-Site header.");
            }

            // 2. Require explicit SPA client marker (blocks simple form/navigation requests)
            string? clientHeader = ctx.Request.Headers["X-SysGuard-Client"].FirstOrDefault();
            if (!string.Equals(clientHeader, "web-ui", StringComparison.Ordinal))
            {
                return (false, StatusCodes.Status403Forbidden, "Missing required X-SysGuard-Client bootstrap header.");
            }

            // 3. Require valid localhost Origin (on POST) or Origin/Referer (on GET)
            string? origin = ctx.Request.Headers.Origin.FirstOrDefault();
            string? referer = ctx.Request.Headers.Referer.FirstOrDefault();
            bool hasValidOrigin = !string.IsNullOrEmpty(origin)
                ? IsAllowedLocalOrigin(origin)
                : (HttpMethods.IsGet(ctx.Request.Method) && IsAllowedLocalOrigin(referer));

            if (!hasValidOrigin)
            {
                return (false, StatusCodes.Status403Forbidden, "Missing or disallowed localhost Origin/Referer header.");
            }

            // 4. OS-Backed Windows User SID verification of the loopback TCP client socket owner
            var verifier = peerVerifier ?? VerifyLoopbackPeerMatchesCurrentUser;
            var (peerOk, peerReason) = verifier(ctx);
            if (!peerOk)
            {
                return (false, StatusCodes.Status403Forbidden, $"OS peer identity verification failed: {peerReason}");
            }

            return (true, StatusCodes.Status200OK, "Authorized");
        }

        /// <summary>
        /// Authorizes WebSocket upgrade requests using strict Origin validation plus either
        /// a single-use short-lived ?ticket= parameter or an X-SysGuard-Token header.
        /// Rejects long-lived ?token= query parameters to prevent URL/log token exposure.
        /// </summary>
        public static (bool Allowed, int StatusCode, string Reason) AuthorizeWebSocketUpgrade(HttpContext ctx)
        {
            string? origin = ctx.Request.Headers.Origin.FirstOrDefault();
            if (!string.IsNullOrEmpty(origin) && !IsAllowedLocalOrigin(origin))
            {
                return (false, StatusCodes.Status403Forbidden, "Forbidden: Cross-origin WebSocket connections rejected.");
            }

            // Reject legacy long-lived ?token= query strings to avoid credential leakage in URLs/logs
            if (!string.IsNullOrEmpty(ctx.Request.Query["token"].FirstOrDefault()))
            {
                return (false, StatusCodes.Status401Unauthorized, "Unauthorized: Long-lived query-string tokens are disabled. Use single-use ?ticket= or X-SysGuard-Token header.");
            }

            string? ticket = ctx.Request.Query["ticket"].FirstOrDefault();
            if (!string.IsNullOrEmpty(ticket))
            {
                if (TryConsumeWebSocketTicket(ticket))
                {
                    return (true, StatusCodes.Status101SwitchingProtocols, "Authorized via single-use ticket.");
                }
                return (false, StatusCodes.Status401Unauthorized, "Unauthorized: Invalid, expired, or already-used WebSocket ticket.");
            }

            string? headerToken = ctx.Request.Headers["X-SysGuard-Token"].FirstOrDefault();
            if (ValidateToken(headerToken))
            {
                return (true, StatusCodes.Status101SwitchingProtocols, "Authorized via header token.");
            }

            return (false, StatusCodes.Status401Unauthorized, "Unauthorized: Valid WebSocket ticket or X-SysGuard-Token header required.");
        }

        /// <summary>
        /// Resolves the Windows kernel-owned PID of the local loopback TCP client socket connected
        /// to Kestrel and verifies its Windows TokenUser SID equals the current Windows user SID.
        /// Fails closed if the socket owner or SID cannot be verified.
        /// </summary>
        public static (bool Verified, string Reason) VerifyLoopbackPeerMatchesCurrentUser(HttpContext ctx)
        {
            if (OperatingSystem.IsLinux())
            {
                return LinuxSecurityApi.VerifyLoopbackPeerMatchesCurrentUser(ctx);
            }

            if (!OperatingSystem.IsWindows())
            {
                return (false, "Unsupported OS for kernel loopback peer identity verification.");
            }

            return VerifyLoopbackPeerMatchesCurrentUserWindows(ctx);
        }

        [SupportedOSPlatform("windows")]
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static (bool Verified, string Reason) VerifyLoopbackPeerMatchesCurrentUserWindows(HttpContext ctx)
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

                if (!TryFindLoopbackClientPid(remoteIp, remotePort, localIp, localPort, out int clientPid))
                {
                    return (false, $"Unable to resolve kernel socket owner PID for loopback peer {remoteIp}:{remotePort}.");
                }

                if (clientPid <= 4)
                {
                    return (false, "Resolved socket owner is a kernel PID.");
                }

                SecurityIdentifier? currentUserSid = WindowsIdentity.GetCurrent().User;
                if (currentUserSid == null)
                {
                    return (false, "Unable to resolve SysGuard process Windows user SID.");
                }

                SecurityIdentifier? peerUserSid = Win32ProcessApi.GetProcessOwnerSid(clientPid);
                if (peerUserSid == null)
                {
                    return (false, $"Unable to verify Windows user SID for peer PID {clientPid} (access denied or exited).");
                }

                if (!peerUserSid.Equals(currentUserSid))
                {
                    return (false, $"Peer PID {clientPid} belongs to a different Windows user account.");
                }

                return (true, $"Verified same Windows user SID (PID {clientPid}).");
            }
            catch (Exception ex)
            {
                return (false, $"Peer identity check error: {ex.Message}");
            }
        }

        private static bool TryFindLoopbackClientPid(
            IPAddress remoteIp,
            int remotePort,
            IPAddress localIp,
            int localPort,
            out int clientPid)
        {
            clientPid = 0;

            IPAddress rIp = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
            IPAddress lIp = localIp.IsIPv4MappedToIPv6 ? localIp.MapToIPv4() : localIp;

            if (rIp.AddressFamily == AddressFamily.InterNetwork && lIp.AddressFamily == AddressFamily.InterNetwork)
            {
                return TryFindIpv4LoopbackClientPid(rIp, remotePort, lIp, localPort, out clientPid);
            }

            if (rIp.AddressFamily == AddressFamily.InterNetworkV6 && lIp.AddressFamily == AddressFamily.InterNetworkV6)
            {
                return TryFindIpv6LoopbackClientPid(rIp, remotePort, lIp, localPort, out clientPid);
            }

            return false;
        }

        private static bool TryFindIpv4LoopbackClientPid(
            IPAddress clientIp,
            int clientPort,
            IPAddress serverIp,
            int serverPort,
            out int clientPid)
        {
            clientPid = 0;
            uint targetClientAddr = BitConverter.ToUInt32(clientIp.GetAddressBytes(), 0);
            uint targetServerAddr = BitConverter.ToUInt32(serverIp.GetAddressBytes(), 0);

            int bufferSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS);
            if (bufferSize <= 0) return false;

            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint ret = GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS);
                if (ret == 122 && bufferSize > 0) // ERROR_INSUFFICIENT_BUFFER retry once
                {
                    Marshal.FreeHGlobal(buffer);
                    buffer = Marshal.AllocHGlobal(bufferSize);
                    ret = GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS);
                }

                if (ret != 0) return false;

                int rowCount = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

                for (int i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                    int rowLocalPort = (int)(((row.localPort & 0xFF) << 8) | ((row.localPort & 0xFF00) >> 8));
                    int rowRemotePort = (int)(((row.remotePort & 0xFF) << 8) | ((row.remotePort & 0xFF00) >> 8));

                    // The client's socket has local=(clientIp:clientPort) and remote=(serverIp:serverPort)
                    if (row.localAddr == targetClientAddr &&
                        rowLocalPort == clientPort &&
                        row.remoteAddr == targetServerAddr &&
                        rowRemotePort == serverPort)
                    {
                        clientPid = (int)row.owningPid;
                        return true;
                    }

                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }

            return false;
        }

        private static bool TryFindIpv6LoopbackClientPid(
            IPAddress clientIp,
            int clientPort,
            IPAddress serverIp,
            int serverPort,
            out int clientPid)
        {
            clientPid = 0;
            byte[] targetClientBytes = clientIp.GetAddressBytes();
            byte[] targetServerBytes = serverIp.GetAddressBytes();

            int bufferSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS);
            if (bufferSize <= 0) return false;

            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint ret = GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS);
                if (ret == 122 && bufferSize > 0)
                {
                    Marshal.FreeHGlobal(buffer);
                    buffer = Marshal.AllocHGlobal(bufferSize);
                    ret = GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS);
                }

                if (ret != 0) return false;

                int rowCount = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();

                for (int i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                    int rowLocalPort = (int)(((row.localPort & 0xFF) << 8) | ((row.localPort & 0xFF00) >> 8));
                    int rowRemotePort = (int)(((row.remotePort & 0xFF) << 8) | ((row.remotePort & 0xFF00) >> 8));

                    if (rowLocalPort == clientPort &&
                        rowRemotePort == serverPort &&
                        row.localAddr != null && row.localAddr.SequenceEqual(targetClientBytes) &&
                        row.remoteAddr != null && row.remoteAddr.SequenceEqual(targetServerBytes))
                    {
                        clientPid = (int)row.owningPid;
                        return true;
                    }

                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }

            return false;
        }
    }
}
