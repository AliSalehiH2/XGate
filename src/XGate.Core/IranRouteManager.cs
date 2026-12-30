using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace XGate.Core;

/// <summary>
/// Installs/removes non-persistent Windows kernel IPv4 routes for geoip:ir directly via iphlpapi.dll
/// (CreateIpForwardEntry2 / DeleteIpForwardEntry2) so Bypass IR downloads (e.g. IDM) hit the physical
/// NIC at full MTU 1500 — completely bypassing Wintun, tun2socks/gVisor, and Xray userspace!
/// As a bonus, XGate's speed meter then reflects ONLY real VPN-tunnel traffic.
/// </summary>
public static class IranRouteManager
{
    // Defense-in-depth bounds against poisoned geoip.dat files:
    // Real Iran IPv4 allocations total ~12–15M addresses across ~1,500–4,000 CIDRs, with no prefix shorter than /10.
    public const uint MinAllowedIpv4Prefix = 10;
    public const ulong MaxAllowedTotalIpv4Addresses = 35_000_000UL;
    public const int MaxAllowedCollapsedCidrs = 10_000;

    private static string ProtectedTrackedFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "XGate", "runtime", "ir-routes.txt");

    private static string LegacyTrackedFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "XGate", "ir-routes.txt");

    private static readonly List<(uint Network, byte Prefix, uint Gateway, int IfIndex)> ActiveRoutes = [];
    private static readonly Lock Sync = new();

    public static int ActiveCount
    {
        get { lock (Sync) return ActiveRoutes.Count; }
    }

    /// <summary>
    /// Parses the "ir" country_code IPv4 CIDRs directly from a v2ray/Xray protobuf geoip.dat file.
    /// Zero external dependencies; collapses duplicate/adjacent prefixes cleanly before install.
    /// </summary>
    public static List<(uint NetworkHostOrder, byte Prefix)> LoadIranIpv4Cidrs(string geoIpDatPath)
    {
        var data = File.ReadAllBytes(geoIpDatPath);
        int pos = 0, n = data.Length;
        var raw = new List<(uint Start, uint End)>();

        while (pos < n)
        {
            if (!TryReadVarint(data, ref pos, out ulong tag)) break;
            int fn = (int)(tag >> 3), wt = (int)(tag & 7);
            if (fn == 1 && wt == 2)
            {
                if (!TryReadVarint(data, ref pos, out ulong len)) break;
                int end = Math.Min(n, pos + (int)len);
                int p = pos;
                string code = "";
                bool sawOversizedIpv4Prefix = false;
                uint badPrefix = 0;
                var cur = new List<(uint Start, uint End)>();
                while (p < end)
                {
                    if (!TryReadVarint(data, ref p, out ulong t2)) break;
                    int fn2 = (int)(t2 >> 3), wt2 = (int)(t2 & 7);
                    if (fn2 == 1 && wt2 == 2)
                    {
                        if (!TryReadVarint(data, ref p, out ulong l2)) break;
                        code = System.Text.Encoding.UTF8.GetString(data, p, (int)l2).ToLowerInvariant();
                        p += (int)l2;
                    }
                    else if (fn2 == 2 && wt2 == 2)
                    {
                        if (!TryReadVarint(data, ref p, out ulong l2)) break;
                        int ce = Math.Min(end, p + (int)l2);
                        int cp = p;
                        byte[]? ipb = null;
                        uint prefix = 0;
                        while (cp < ce)
                        {
                            if (!TryReadVarint(data, ref cp, out ulong t3)) break;
                            int fn3 = (int)(t3 >> 3), wt3 = (int)(t3 & 7);
                            if (fn3 == 1 && wt3 == 2)
                            {
                                if (!TryReadVarint(data, ref cp, out ulong l3)) break;
                                if (l3 == 4)
                                {
                                    ipb = new byte[4];
                                    Array.Copy(data, cp, ipb, 0, 4);
                                }
                                cp += (int)l3;
                            }
                            else if (fn3 == 2 && wt3 == 0)
                            {
                                TryReadVarint(data, ref cp, out ulong pv);
                                prefix = (uint)pv;
                            }
                            else
                            {
                                SkipField(data, ref cp, wt3);
                            }
                        }
                        if (ipb != null)
                        {
                            if (prefix < MinAllowedIpv4Prefix || prefix > 32)
                            {
                                sawOversizedIpv4Prefix = true;
                                badPrefix = prefix;
                            }
                            else
                            {
                                uint ip = ((uint)ipb[0] << 24) | ((uint)ipb[1] << 16) | ((uint)ipb[2] << 8) | ipb[3];
                                uint mask = uint.MaxValue << (32 - (int)prefix);
                                uint start = ip & mask;
                                uint finish = start | ~mask;
                                cur.Add((start, finish));
                            }
                        }
                        p = ce;
                    }
                    else
                    {
                        SkipField(data, ref p, wt2);
                    }
                }
                if (code == "ir")
                {
                    if (sawOversizedIpv4Prefix)
                        throw new InvalidDataException($"Refusing untrusted geoip.dat: IR entry contains disallowed IPv4 prefix /{badPrefix} (minimum allowed is /{MinAllowedIpv4Prefix}).");
                    raw.AddRange(cur);
                }
                pos = end;
            }
            else
            {
                SkipField(data, ref pos, wt);
            }
        }

        // Sort & merge overlapping/adjacent intervals, then split back into minimal aligned CIDR blocks
        if (raw.Count == 0) return [];
        raw.Sort((a, b) => a.Start != b.Start ? a.Start.CompareTo(b.Start) : a.End.CompareTo(b.End));

        var merged = new List<(uint Start, uint End)>();
        var (cs, ceEnd) = raw[0];
        for (int i = 1; i < raw.Count; i++)
        {
            var (s, e) = raw[i];
            if ((ulong)s <= (ulong)ceEnd + 1UL)
            {
                if (e > ceEnd) ceEnd = e;
            }
            else
            {
                merged.Add((cs, ceEnd));
                cs = s; ceEnd = e;
            }
        }
        merged.Add((cs, ceEnd));

        var result = new List<(uint NetworkHostOrder, byte Prefix)>(merged.Count + 64);
        ulong totalCoveredAddresses = 0;
        foreach (var (start, end) in merged)
        {
            totalCoveredAddresses += (ulong)end - start + 1UL;
            if (totalCoveredAddresses > MaxAllowedTotalIpv4Addresses)
            {
                throw new InvalidDataException(
                    $"Refusing untrusted geoip.dat: IR IPv4 coverage exceeds safety cap ({totalCoveredAddresses:N0} > {MaxAllowedTotalIpv4Addresses:N0} addresses).");
            }

            ulong cur = start;
            ulong last = end;
            while (cur <= last)
            {
                // Max block size aligned at cur
                int maxAlign = cur == 0 ? 32 : TrailingZeroCount((uint)cur);
                ulong remaining = last - cur + 1;
                int maxFit = 63 - System.Numerics.BitOperations.LeadingZeroCount(remaining);
                int blockLog = Math.Min(maxAlign, maxFit);
                byte prefix = (byte)(32 - blockLog);
                result.Add(((uint)cur, prefix));
                if (result.Count > MaxAllowedCollapsedCidrs)
                {
                    throw new InvalidDataException(
                        $"Refusing untrusted geoip.dat: IR CIDR count exceeds safety cap ({result.Count} > {MaxAllowedCollapsedCidrs}).");
                }
                cur += 1UL << blockLog;
            }
        }
        return result;
    }

    public static (int Added, int Skipped) InstallRoutes(
        string geoIpDatPath,
        int physicalIfIndex,
        string physicalGateway,
        string? excludeServerIp = null,
        Action<string>? log = null)
    {
        if (!WindowsNetworkCleaner.IsAdministrator()) return (0, 0);
        if (!IPAddress.TryParse(physicalGateway, out var gwAddr) || gwAddr.AddressFamily != AddressFamily.InterNetwork)
            return (0, 0);

        RemoveRoutes();

        var cidrs = LoadIranIpv4Cidrs(geoIpDatPath);
        if (cidrs.Count == 0)
        {
            log?.Invoke("[BypassIR] No IPv4 IR CIDRs found in geoip.dat; keeping Xray-level bypass.");
            return (0, 0);
        }

        uint gwNetOrder = BitConverter.ToUInt32(gwAddr.GetAddressBytes(), 0);
        uint exclHost = 0;
        bool hasExcl = IPAddress.TryParse(excludeServerIp, out var exclAddr) &&
                       exclAddr.AddressFamily == AddressFamily.InterNetwork;
        if (hasExcl)
        {
            var b = exclAddr!.GetAddressBytes();
            exclHost = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        int added = 0, skipped = 0;
        var trackLines = new List<string>(cidrs.Count);

        lock (Sync)
        {
            foreach (var (netHost, prefix) in cidrs)
            {
                // Skip exact /32 match of VPN server IP (already managed separately)
                if (hasExcl && prefix == 32 && netHost == exclHost) { skipped++; continue; }

                var row = BuildRow(netHost, prefix, gwNetOrder, physicalIfIndex);
                uint rc = CreateIpForwardEntry2(ref row);
                if (rc == 0) // NO_ERROR
                {
                    ActiveRoutes.Add((netHost, prefix, gwNetOrder, physicalIfIndex));
                    trackLines.Add($"{netHost}|{prefix}|{gwNetOrder}|{physicalIfIndex}");
                    added++;
                }
                else if (rc == 5010) // ERROR_OBJECT_ALREADY_EXISTS — don't track pre-existing OS routes
                {
                    skipped++;
                }
                else
                {
                    skipped++;
                }
            }
        }

        try
        {
            var rtDir = CoreUpdater.EnsureAdminOnlyDirectory(Path.GetDirectoryName(ProtectedTrackedFilePath)!);
            File.WriteAllLines(Path.Combine(rtDir, "ir-routes.txt"), trackLines);
        }
        catch { }

        log?.Invoke($"[BypassIR] Installed {added} native kernel IR routes -> if={physicalIfIndex} (gw={physicalGateway}, MTU 1500 direct, skipped={skipped}).");
        return (added, skipped);
    }

    public static int RemoveRoutes(Action<string>? log = null)
    {
        if (!WindowsNetworkCleaner.IsAdministrator()) return 0;
        int removed = 0;
        List<(uint Network, byte Prefix, uint Gateway, int IfIndex)> toDelete;

        lock (Sync)
        {
            toDelete = [.. ActiveRoutes];
            ActiveRoutes.Clear();
        }

        // Also clean any orphaned routes recorded before a crash/restart (protected path + legacy path)
        foreach (var trackFile in new[] { ProtectedTrackedFilePath, LegacyTrackedFilePath })
        {
            try
            {
                if (!File.Exists(trackFile)) continue;
                foreach (var line in File.ReadAllLines(trackFile))
                {
                    var parts = line.Split('|');
                    if (parts.Length == 4 &&
                        uint.TryParse(parts[0], out var net) &&
                        byte.TryParse(parts[1], out var pfx) &&
                        uint.TryParse(parts[2], out var gw) &&
                        int.TryParse(parts[3], out var ifIdx))
                    {
                        toDelete.Add((net, pfx, gw, ifIdx));
                    }
                }
                File.Delete(trackFile);
            }
            catch { }
        }

        if (toDelete.Count == 0) return 0;

        foreach (var (net, prefix, gw, ifIdx) in toDelete.Distinct())
        {
            var row = BuildRow(net, prefix, gw, ifIdx);
            if (DeleteIpForwardEntry2(ref row) == 0) removed++;
        }

        if (removed > 0)
            log?.Invoke($"[BypassIR] Removed {removed} native kernel IR routes.");
        return removed;
    }

    private static MIB_IPFORWARD_ROW2 BuildRow(uint netHostOrder, byte prefix, uint gwNetOrder, int ifIndex)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceIndex = (uint)ifIndex;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr = HostToNetUint(netHostOrder);
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop.si_family = AF_INET;
        row.NextHop.Ipv4.sin_addr = gwNetOrder;
        row.Metric = 1;
        row.Protocol = 3; // MIB_IPPROTO_NETMGMT
        row.Origin = 1;   // NlroManual
        row.Immortal = 0; // non-persistent (disappears on reboot too)
        return row;
    }

    private static uint HostToNetUint(uint h)
        => ((h & 0x000000FFu) << 24) |
           ((h & 0x0000FF00u) << 8) |
           ((h & 0x00FF0000u) >> 8) |
           ((h & 0xFF000000u) >> 24);

    private static int TrailingZeroCount(uint v) => System.Numerics.BitOperations.TrailingZeroCount(v);

    private static bool TryReadVarint(byte[] buf, ref int pos, out ulong val)
    {
        val = 0;
        int shift = 0;
        while (pos < buf.Length)
        {
            byte b = buf[pos++];
            val |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) return true;
            shift += 7;
            if (shift > 63) return false;
        }
        return false;
    }

    private static void SkipField(byte[] buf, ref int pos, int wireType)
    {
        switch (wireType)
        {
            case 0: TryReadVarint(buf, ref pos, out _); break;
            case 1: pos = Math.Min(buf.Length, pos + 8); break;
            case 2:
                if (TryReadVarint(buf, ref pos, out ulong len))
                    pos = Math.Min(buf.Length, pos + (int)len);
                break;
            case 5: pos = Math.Min(buf.Length, pos + 4); break;
            default: pos = buf.Length; break;
        }
    }

    // ==================== Win32 iphlpapi.dll NetIO structs (x64 layout) ====================
    private const ushort AF_INET = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct SOCKADDR_IN
    {
        public ushort sin_family;
        public ushort sin_port;
        public uint sin_addr;
        public uint sin_zero1;
        public uint sin_zero2;
    }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    private struct SOCKADDR_INET
    {
        [FieldOffset(0)] public ushort si_family;
        [FieldOffset(0)] public SOCKADDR_IN Ipv4;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct IP_ADDRESS_PREFIX
    {
        public SOCKADDR_INET Prefix;
        public byte PrefixLength;
        public byte Pad1;
        public ushort Pad2;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct MIB_IPFORWARD_ROW2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public IP_ADDRESS_PREFIX DestinationPrefix;
        public SOCKADDR_INET NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime;
        public uint PreferredLifetime;
        public uint Metric;
        public uint Protocol;
        public byte Loopback;
        public byte AutoconfigureAddress;
        public byte Publish;
        public byte Immortal;
        public uint Age;
        public uint Origin;
    }

    [DllImport("iphlpapi.dll")]
    private static extern void InitializeIpForwardEntry(out MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll")]
    private static extern uint CreateIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll")]
    private static extern uint DeleteIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);
}
