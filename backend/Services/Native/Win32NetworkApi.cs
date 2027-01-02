using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using SysGuard.Backend.Services.Native.Linux;
using SysGuard.Backend.Services.Network;

namespace SysGuard.Backend.Services.Native;

public static class Win32NetworkApi
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const uint ERROR_INSUFFICIENT_BUFFER = 122;

    public enum TCP_TABLE_CLASS
    {
        TCP_TABLE_BASIC_LISTENER,
        TCP_TABLE_BASIC_CONNECTIONS,
        TCP_TABLE_BASIC_ALL,
        TCP_TABLE_OWNER_PID_LISTENER,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
        TCP_TABLE_OWNER_PID_ALL,
        TCP_TABLE_OWNER_MODULE_LISTENER,
        TCP_TABLE_OWNER_MODULE_CONNECTIONS,
        TCP_TABLE_OWNER_MODULE_ALL
    }

    public enum UDP_TABLE_CLASS
    {
        UDP_TABLE_BASIC,
        UDP_TABLE_OWNER_PID,
        UDP_TABLE_OWNER_MODULE
    }

    public enum MIB_TCP_STATE
    {
        CLOSED = 1,
        LISTENING = 2,
        SYN_SENT = 3,
        SYN_RCVD = 4,
        ESTABLISHED = 5,
        FIN_WAIT1 = 6,
        FIN_WAIT2 = 7,
        CLOSE_WAIT = 8,
        CLOSING = 9,
        LAST_ACK = 10,
        TIME_WAIT = 11,
        DELETE_TCB = 12
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public byte localPort1;
        public byte localPort2;
        public byte localPort3;
        public byte localPort4;
        public uint remoteAddr;
        public byte remotePort1;
        public byte remotePort2;
        public byte remotePort3;
        public byte remotePort4;
        public uint owningPid;

        public ushort LocalPort => (ushort)((localPort1 << 8) + localPort2);
        public ushort RemotePort => (ushort)((remotePort1 << 8) + remotePort2);
        public IPAddress LocalAddress => new IPAddress(localAddr);
        public IPAddress RemoteAddress => new IPAddress(remoteAddr);
        public MIB_TCP_STATE State => (MIB_TCP_STATE)state;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] localAddr;
        public uint localScopeId;
        public byte localPort1;
        public byte localPort2;
        public byte localPort3;
        public byte localPort4;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] remoteAddr;
        public uint remoteScopeId;
        public byte remotePort1;
        public byte remotePort2;
        public byte remotePort3;
        public byte remotePort4;
        public uint state;
        public uint owningPid;

        public ushort LocalPort => (ushort)((localPort1 << 8) + localPort2);
        public ushort RemotePort => (ushort)((remotePort1 << 8) + remotePort2);
        public IPAddress LocalAddress => new IPAddress(localAddr ?? new byte[16]);
        public IPAddress RemoteAddress => new IPAddress(remoteAddr ?? new byte[16]);
        public MIB_TCP_STATE State => (MIB_TCP_STATE)state;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_UDPROW_OWNER_PID
    {
        public uint localAddr;
        public byte localPort1;
        public byte localPort2;
        public byte localPort3;
        public byte localPort4;
        public uint owningPid;

        public ushort LocalPort => (ushort)((localPort1 << 8) + localPort2);
        public IPAddress LocalAddress => new IPAddress(localAddr);
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] localAddr;
        public uint localScopeId;
        public byte localPort1;
        public byte localPort2;
        public byte localPort3;
        public byte localPort4;
        public uint owningPid;

        public ushort LocalPort => (ushort)((localPort1 << 8) + localPort2);
        public IPAddress LocalAddress => new IPAddress(localAddr ?? new byte[16]);
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        TCP_TABLE_CLASS TableClass,
        uint Reserved = 0);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        UDP_TABLE_CLASS TableClass,
        uint Reserved = 0);

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);

    /// <summary>
    /// Forces termination of an individual active IPv4 TCP connection via MIB_TCP_STATE.DELETE_TCB.
    /// Rejects IPv6 endpoints explicitly because Win32 SetTcpEntry is IPv4-only.
    /// </summary>
    public static bool CloseTcpConnection(string localEndpoint, string remoteEndpoint, out string error)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxNetworkApi.CloseTcpConnection(localEndpoint, remoteEndpoint, out error);
        }

        if (!OperatingSystem.IsWindows())
        {
            error = "TCP socket termination is supported on Windows and Linux.";
            return false;
        }

        error = string.Empty;
        try
        {
            if (!IPEndPoint.TryParse(localEndpoint, out var localEp) || !IPEndPoint.TryParse(remoteEndpoint, out var remoteEp))
            {
                error = "Invalid IP endpoint format (expected IP:Port).";
                return false;
            }

            if (localEp.AddressFamily != AddressFamily.InterNetwork || remoteEp.AddressFamily != AddressFamily.InterNetwork)
            {
                error = "Win32 SetTcpEntry only supports terminating IPv4 TCP sockets (IPv6 socket termination is not supported by this API).";
                return false;
            }

            ushort lPort = (ushort)localEp.Port;
            ushort rPort = (ushort)remoteEp.Port;

            uint localPortNet = (uint)((lPort >> 8) | ((lPort & 0xFF) << 8));
            uint remotePortNet = (uint)((rPort >> 8) | ((rPort & 0xFF) << 8));

            uint localAddr = BitConverter.ToUInt32(localEp.Address.GetAddressBytes(), 0);
            uint remoteAddr = BitConverter.ToUInt32(remoteEp.Address.GetAddressBytes(), 0);

            var row = new MIB_TCPROW
            {
                dwState = (uint)MIB_TCP_STATE.DELETE_TCB,
                dwLocalAddr = localAddr,
                dwLocalPort = localPortNet,
                dwRemoteAddr = remoteAddr,
                dwRemotePort = remotePortNet
            };

            uint result = SetTcpEntry(ref row);
            if (result == 0)
            {
                return true;
            }

            error = $"SetTcpEntry returned status {result}";
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public class SocketConnection
    {
        public string Protocol { get; set; } = "TCP";
        public string AddressFamily { get; set; } = "IPv4";
        public string LocalEndpoint { get; set; } = string.Empty;
        public string RemoteEndpoint { get; set; } = string.Empty;
        public string State { get; set; } = string.Empty;
        public int Pid { get; set; }
        public string ProcessName { get; set; } = string.Empty;
        public string? ExecutablePath { get; set; }
        public bool IsSuspicious { get; set; }
        public string? AnomalyReason { get; set; }

        public string? RemoteIp { get; set; }
        public string? City { get; set; }
        public string? Country { get; set; }
        public string? CountryCode { get; set; }
        public double? Latitude { get; set; }
        public double? Longitude { get; set; }
        public string? Isp { get; set; }
        public bool IsLocal { get; set; }
    }

    private static readonly HashSet<string> SuspiciousNetworkShells = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta",
        "certutil", "bitsadmin", "rundll32", "regsvr32", "msiexec", "wmic",
        // Linux reverse-shell / staging utilities
        "sh", "bash", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat"
    };

    public static List<SocketConnection> GetAllActiveConnections(
        Dictionary<int, string> pidToNameMap,
        Dictionary<int, string>? pidToPathMap = null)
    {
        if (OperatingSystem.IsLinux())
        {
            return LinuxNetworkApi.GetAllActiveConnections(pidToNameMap, pidToPathMap);
        }

        if (!OperatingSystem.IsWindows())
        {
            return new List<SocketConnection>();
        }

        var connections = new List<SocketConnection>();

        // 1. IPv4 TCP
        EnumerateTcpTable(AF_INET, pidToNameMap, pidToPathMap, connections);

        // 2. IPv6 TCP
        EnumerateTcpTable(AF_INET6, pidToNameMap, pidToPathMap, connections);

        // 3. IPv4 UDP
        EnumerateUdpTable(AF_INET, pidToNameMap, pidToPathMap, connections);

        // 4. IPv6 UDP
        EnumerateUdpTable(AF_INET6, pidToNameMap, pidToPathMap, connections);

        return connections;
    }

    private static void EnumerateTcpTable(
        int addressFamily,
        Dictionary<int, string> pidToNameMap,
        Dictionary<int, string>? pidToPathMap,
        List<SocketConnection> connections)
    {
        int bufferSize = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, addressFamily, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL);
        if (bufferSize <= 0) return;

        IntPtr pTable = IntPtr.Zero;
        try
        {
            uint ret = ERROR_INSUFFICIENT_BUFFER;
            for (int attempt = 0; attempt < 3 && ret == ERROR_INSUFFICIENT_BUFFER && bufferSize > 0; attempt++)
            {
                if (pTable != IntPtr.Zero) Marshal.FreeHGlobal(pTable);
                pTable = Marshal.AllocHGlobal(bufferSize);
                ret = GetExtendedTcpTable(pTable, ref bufferSize, true, addressFamily, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL);
            }

            if (ret != 0 || pTable == IntPtr.Zero) return;

            int numEntries = Marshal.ReadInt32(pTable);
            IntPtr rowPtr = IntPtr.Add(pTable, 4);

            if (addressFamily == AF_INET)
            {
                int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
                for (int i = 0; i < numEntries; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                    int pid = (int)row.owningPid;
                    pidToNameMap.TryGetValue(pid, out var procName);
                    string? exePath = null;
                    pidToPathMap?.TryGetValue(pid, out exePath);

                    string remoteStr = row.RemoteAddress.Equals(IPAddress.Any) ? "*:*" : $"{row.RemoteAddress}:{row.RemotePort}";
                    var conn = new SocketConnection
                    {
                        Protocol = "TCP",
                        AddressFamily = "IPv4",
                        LocalEndpoint = $"{row.LocalAddress}:{row.LocalPort}",
                        RemoteEndpoint = remoteStr,
                        State = row.State.ToString(),
                        Pid = pid,
                        ProcessName = procName ?? "Unknown",
                        ExecutablePath = exePath
                    };

                    FlagSuspiciousSocket(conn);
                    connections.Add(conn);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
            else
            {
                int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();
                for (int i = 0; i < numEntries; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                    int pid = (int)row.owningPid;
                    pidToNameMap.TryGetValue(pid, out var procName);
                    string? exePath = null;
                    pidToPathMap?.TryGetValue(pid, out exePath);

                    string remoteStr = row.RemoteAddress.Equals(IPAddress.IPv6Any) ? "*:*" : $"[{row.RemoteAddress}]:{row.RemotePort}";
                    var conn = new SocketConnection
                    {
                        Protocol = "TCP",
                        AddressFamily = "IPv6",
                        LocalEndpoint = $"[{row.LocalAddress}]:{row.LocalPort}",
                        RemoteEndpoint = remoteStr,
                        State = row.State.ToString(),
                        Pid = pid,
                        ProcessName = procName ?? "Unknown",
                        ExecutablePath = exePath
                    };

                    FlagSuspiciousSocket(conn);
                    connections.Add(conn);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
        }
        finally
        {
            if (pTable != IntPtr.Zero) Marshal.FreeHGlobal(pTable);
        }
    }

    private static void EnumerateUdpTable(
        int addressFamily,
        Dictionary<int, string> pidToNameMap,
        Dictionary<int, string>? pidToPathMap,
        List<SocketConnection> connections)
    {
        int bufferSize = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, true, addressFamily, UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID);
        if (bufferSize <= 0) return;

        IntPtr pTable = IntPtr.Zero;
        try
        {
            uint ret = ERROR_INSUFFICIENT_BUFFER;
            for (int attempt = 0; attempt < 3 && ret == ERROR_INSUFFICIENT_BUFFER && bufferSize > 0; attempt++)
            {
                if (pTable != IntPtr.Zero) Marshal.FreeHGlobal(pTable);
                pTable = Marshal.AllocHGlobal(bufferSize);
                ret = GetExtendedUdpTable(pTable, ref bufferSize, true, addressFamily, UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID);
            }

            if (ret != 0 || pTable == IntPtr.Zero) return;

            int numEntries = Marshal.ReadInt32(pTable);
            IntPtr rowPtr = IntPtr.Add(pTable, 4);

            if (addressFamily == AF_INET)
            {
                int rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();
                for (int i = 0; i < numEntries; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(rowPtr);
                    int pid = (int)row.owningPid;
                    pidToNameMap.TryGetValue(pid, out var procName);
                    string? exePath = null;
                    pidToPathMap?.TryGetValue(pid, out exePath);

                    var conn = new SocketConnection
                    {
                        Protocol = "UDP",
                        AddressFamily = "IPv4",
                        LocalEndpoint = $"{row.LocalAddress}:{row.LocalPort}",
                        RemoteEndpoint = "*:*",
                        State = "N/A",
                        Pid = pid,
                        ProcessName = procName ?? "Unknown",
                        ExecutablePath = exePath
                    };

                    FlagSuspiciousSocket(conn);
                    connections.Add(conn);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
            else
            {
                int rowSize = Marshal.SizeOf<MIB_UDP6ROW_OWNER_PID>();
                for (int i = 0; i < numEntries; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_UDP6ROW_OWNER_PID>(rowPtr);
                    int pid = (int)row.owningPid;
                    pidToNameMap.TryGetValue(pid, out var procName);
                    string? exePath = null;
                    pidToPathMap?.TryGetValue(pid, out exePath);

                    var conn = new SocketConnection
                    {
                        Protocol = "UDP",
                        AddressFamily = "IPv6",
                        LocalEndpoint = $"[{row.LocalAddress}]:{row.LocalPort}",
                        RemoteEndpoint = "*:*",
                        State = "N/A",
                        Pid = pid,
                        ProcessName = procName ?? "Unknown",
                        ExecutablePath = exePath
                    };

                    FlagSuspiciousSocket(conn);
                    connections.Add(conn);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
        }
        finally
        {
            if (pTable != IntPtr.Zero) Marshal.FreeHGlobal(pTable);
        }
    }

    public static void FlagSuspiciousSocket(SocketConnection conn)
    {
        if (string.IsNullOrWhiteSpace(conn.ProcessName)) return;
        string cleanName = Path.GetFileName(conn.ProcessName.Trim());
        if (cleanName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            cleanName = cleanName[..^4];
        }

        if (!SuspiciousNetworkShells.Contains(cleanName)) return;
        if (string.IsNullOrWhiteSpace(conn.RemoteEndpoint) || conn.RemoteEndpoint == "*:*") return;

        string remoteIp = ExtractEndpointIp(conn.RemoteEndpoint);
        if (!GeoIpService.IsPrivateOrLocalIp(remoteIp))
        {
            conn.IsSuspicious = true;
            conn.AnomalyReason = $"Command/LOLBin host '{conn.ProcessName}' connected to external {conn.AddressFamily} endpoint {conn.RemoteEndpoint}";
        }
    }

    private static string ExtractEndpointIp(string endpoint)
    {
        if (endpoint.StartsWith('['))
        {
            int end = endpoint.IndexOf(']');
            if (end > 1) return endpoint[1..end];
        }
        int colon = endpoint.LastIndexOf(':');
        return colon > 0 ? endpoint[..colon] : endpoint;
    }
}
