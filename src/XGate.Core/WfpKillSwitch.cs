using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace XGate.Core;

/// <summary>
/// Native Windows Filtering Platform (WFP / fwpuclnt.dll) Kill Switch using the same
/// high-priority dedicated-sublayer architecture as Mullvad VPN, ProtonVPN, and WireGuard for Windows.
///
/// Design invariants:
/// - Runs inside a dedicated persistent XGate WFP sublayer (weight 0xFFFF) so crashes remain fail-closed.
/// - All rule updates execute inside a single atomic WFP kernel transaction (zero millisecond switch gap).
/// - Narrowest possible permit rule: ONLY the exact active xray.exe binary (FWPM_CONDITION_ALE_APP_ID)
///   connecting to ONLY the active VPN server IPv4 address and port (TCP/UDP).
/// - Permits Wintun tunnel local IP (198.18.0.1), loopback (IS_LOOPBACK), RFC1918/APIPA LAN &amp; DHCP.
/// - Blocks ALL other outbound IPv4 and IPv6 traffic across ALL adapters (Wi-Fi, Ethernet, USB tether).
/// </summary>
public static class WfpKillSwitch
{
    public static readonly Guid ProviderKey = new("7E4A1C2B-9D8E-4F3A-B6C5-102938475601");
    public static readonly Guid SubLayerKey = new("7E4A1C2B-9D8E-4F3A-B6C5-102938475602");

    // Windows SDK 26100 fwpmu.h verified GUIDs
    private static readonly Guid LayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid ConditionAleAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid ConditionIpLocalAddress = new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    private static readonly Guid ConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid ConditionIpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid ConditionFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");

    private const uint RpcCAuthnWinnt = 10;
    private const uint FwpmProviderFlagPersistent = 0x00000001;
    private const uint FwpmSublayerFlagPersistent = 0x00000001;
    private const uint FwpmFilterFlagPersistent = 0x00000001;
    private const uint FwpActionBlock = 0x00001001;
    private const uint FwpActionPermit = 0x00001002;
    private const uint FwpConditionFlagIsLoopback = 0x00000001;
    private const uint FwpEAlreadyExists = 0x80320009;
    private const uint FwpESublayerNotFound = 0x80320007;
    private const uint FwpEProviderNotFound = 0x80320005;

    private const uint FwpUint8 = 1;
    private const uint FwpUint16 = 2;
    private const uint FwpUint32 = 3;
    private const uint FwpByteBlobType = 12;
    private const uint FwpV4AddrMask = 0x100;
    private const uint FwpV6AddrMask = 0x101;

    private const uint FwpMatchEqual = 0;
    private const uint FwpMatchFlagsAllSet = 6;

    private const byte IpProtoTcp = 6;
    private const byte IpProtoUdp = 17;

    private static readonly Lock Sync = new();

    private static readonly Guid[] KnownFilterKeys =
    [
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475701"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475702"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475703"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475704"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475705"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475706"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475707"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475708"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-102938475709"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-10293847570A"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-10293847570B"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-10293847570C"),
        new("7E4A1C2B-9D8E-4F3A-B6C5-10293847570D")
    ];

    /// <summary>
    /// Verifies native 64-bit Windows SDK 26100 WFP struct sizes &amp; offsets (tested in CI).
    /// </summary>
    public static (int FilterSize, int SubLayerOffset, int FilterIdOffset, int ConditionSize) GetNativeStructLayoutMetrics() =>
    (
        Marshal.SizeOf<FwpmFilter0>(),
        (int)Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.subLayerKey)),
        (int)Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.filterId)),
        Marshal.SizeOf<FwpmFilterCondition0>()
    );

    /// <summary>
    /// Arms or atomically updates the native WFP Kill Switch for the exact active Xray binary,
    /// server IPv4 address, and port. Returns true ONLY if the transaction commits AND read-back
    /// enumeration confirms the filters are active in the Windows Base Filtering Engine (BFE).
    /// </summary>
    public static bool Enable(
        string xrayExePath,
        IPAddress serverIpv4,
        int serverPort,
        bool allowUdpToServer = true,
        string tunLocalIpv4 = "198.18.0.1",
        Action<string>? log = null)
    {
        if (!WindowsNetworkCleaner.IsAdministrator()) return false;
        if (serverIpv4.AddressFamily != AddressFamily.InterNetwork) return false;
        if (serverPort is < 1 or > 65535) return false;
        if (string.IsNullOrWhiteSpace(xrayExePath) || !File.Exists(xrayExePath)) return false;
        if (!IPAddress.TryParse(tunLocalIpv4, out var tunIp) || tunIp.AddressFamily != AddressFamily.InterNetwork)
            return false;

        lock (Sync)
        {
            IntPtr engine = IntPtr.Zero;
            IntPtr appIdBlob = IntPtr.Zero;
            var allocs = new List<IntPtr>();
            bool inTxn = false;

            try
            {
                uint rc = FwpmGetAppIdFromFileName0(xrayExePath, out appIdBlob);
                if (rc != 0 || appIdBlob == IntPtr.Zero)
                {
                    log?.Invoke($"[WFP] Failed to resolve AppId for '{xrayExePath}' (0x{rc:X8}).");
                    return false;
                }

                rc = FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out engine);
                if (rc != 0 || engine == IntPtr.Zero)
                {
                    log?.Invoke($"[WFP] FwpmEngineOpen0 failed (0x{rc:X8}).");
                    return false;
                }

                rc = FwpmTransactionBegin0(engine, 0);
                if (rc != 0)
                {
                    log?.Invoke($"[WFP] FwpmTransactionBegin0 failed (0x{rc:X8}).");
                    return false;
                }
                inTxn = true;

                EnsureProviderAndSubLayer(engine, allocs);

                // Delete any prior XGate WFP filters inside this SAME transaction so switching has ZERO gap!
                DeleteAllProviderFilters(engine);

                var providerKeyPtr = AllocGuid(ProviderKey, allocs);
                uint serverHostOrder = Ipv4ToHostUint(serverIpv4);
                uint tunHostOrder = Ipv4ToHostUint(tunIp);

                // 1. Weight 15: Permit ONLY active xray.exe -> active server IPv4 : active port (TCP)
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[0], LayerAleAuthConnectV4, "XGate Permit Active Xray TCP",
                    FwpActionPermit, weight: 15,
                    [
                        CondAppId(appIdBlob),
                        CondRemoteV4Mask(serverHostOrder, 0xFFFFFFFFu, allocs),
                        CondRemotePort((ushort)serverPort),
                        CondProtocol(IpProtoTcp)
                    ]);

                if (allowUdpToServer)
                {
                    AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[1], LayerAleAuthConnectV4, "XGate Permit Active Xray UDP",
                        FwpActionPermit, weight: 15,
                        [
                            CondAppId(appIdBlob),
                            CondRemoteV4Mask(serverHostOrder, 0xFFFFFFFFu, allocs),
                            CondRemotePort((ushort)serverPort),
                            CondProtocol(IpProtoUdp)
                        ]);
                }

                // 2. Weight 14: Permit all outbound traffic originating from Wintun tunnel IP (198.18.0.1)
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[2], LayerAleAuthConnectV4, "XGate Permit Wintun Tunnel",
                    FwpActionPermit, weight: 14,
                    [
                        CondLocalV4Mask(tunHostOrder, 0xFFFFFFFFu, allocs)
                    ]);

                // 3. Weight 13: Permit Loopback (IPv4 & IPv6) so local SOCKS5 127.0.0.1:20808 & local IPC work
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[3], LayerAleAuthConnectV4, "XGate Permit Loopback v4",
                    FwpActionPermit, weight: 13, [CondLoopback()]);
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[4], LayerAleAuthConnectV6, "XGate Permit Loopback v6",
                    FwpActionPermit, weight: 13, [CondLoopback()]);

                // 4. Weight 12: Permit RFC1918 LAN, APIPA, DHCP (UDP:67), and IPv6 Link-Local (fe80::/10)
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[5], LayerAleAuthConnectV4, "XGate Permit LAN 10/8",
                    FwpActionPermit, weight: 12, [CondRemoteV4Mask(0x0A000000u, 0xFF000000u, allocs)]);
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[6], LayerAleAuthConnectV4, "XGate Permit LAN 172.16/12",
                    FwpActionPermit, weight: 12, [CondRemoteV4Mask(0xAC100000u, 0xFFF00000u, allocs)]);
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[7], LayerAleAuthConnectV4, "XGate Permit LAN 192.168/16",
                    FwpActionPermit, weight: 12, [CondRemoteV4Mask(0xC0A80000u, 0xFFFF0000u, allocs)]);
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[8], LayerAleAuthConnectV4, "XGate Permit APIPA 169.254/16",
                    FwpActionPermit, weight: 12, [CondRemoteV4Mask(0xA9FE0000u, 0xFFFF0000u, allocs)]);
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[9], LayerAleAuthConnectV4, "XGate Permit DHCPv4",
                    FwpActionPermit, weight: 12, [CondProtocol(IpProtoUdp), CondRemotePort(67)]);
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[10], LayerAleAuthConnectV6, "XGate Permit IPv6 Link-Local",
                    FwpActionPermit, weight: 12, [CondRemoteV6LinkLocal(allocs)]);

                // 5. Weight 1: Catch-all BLOCK all other outbound IPv4 & IPv6 across EVERY adapter!
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[11], LayerAleAuthConnectV4, "XGate Kill Switch Block All v4",
                    FwpActionBlock, weight: 1, []);
                AddFilter(engine, allocs, providerKeyPtr, KnownFilterKeys[12], LayerAleAuthConnectV6, "XGate Kill Switch Block All v6",
                    FwpActionBlock, weight: 1, []);

                rc = FwpmTransactionCommit0(engine);
                if (rc != 0)
                {
                    log?.Invoke($"[WFP] FwpmTransactionCommit0 failed (0x{rc:X8}).");
                    return false;
                }
                inTxn = false;

                int activeCount = CountActiveFilters(engine);
                if (activeCount < 10)
                {
                    log?.Invoke($"[WFP] Post-commit verification failed: expected >=10 filters, found {activeCount}. Rolling back!");
                    // Clean up committed filters immediately so we never leave an orphaned lockout!
                    if (FwpmTransactionBegin0(engine, 0) == 0)
                    {
                        DeleteAllProviderFilters(engine);
                        _ = FwpmTransactionCommit0(engine);
                    }
                    return false;
                }

                log?.Invoke($"[WFP] Armed atomic native WFP Kill Switch ({activeCount} kernel BFE filters: ONLY '{Path.GetFileName(xrayExePath)}' -> {serverIpv4}:{serverPort} + Wintun/LAN permitted; all other IPv4/IPv6 blocked).");
                return true;
            }
            catch (Exception ex)
            {
                log?.Invoke($"[WFP] Exception while arming Kill Switch: {ex.Message}");
                return false;
            }
            finally
            {
                if (inTxn && engine != IntPtr.Zero)
                    _ = FwpmTransactionAbort0(engine);
                if (engine != IntPtr.Zero)
                    _ = FwpmEngineClose0(engine);
                if (appIdBlob != IntPtr.Zero)
                    FwpmFreeMemory0(ref appIdBlob);
                foreach (var ptr in allocs)
                    Marshal.FreeHGlobal(ptr);
            }
        }
    }

    public static bool HasActiveFilters() => GetActiveFilterCount() > 0;

    public static int GetActiveFilterCount()
    {
        if (!WindowsNetworkCleaner.IsAdministrator()) return 0;
        lock (Sync)
        {
            IntPtr engine = IntPtr.Zero;
            try
            {
                if (FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out engine) != 0 || engine == IntPtr.Zero)
                    return 0;
                return CountActiveFilters(engine);
            }
            catch
            {
                return 0;
            }
            finally
            {
                if (engine != IntPtr.Zero)
                    _ = FwpmEngineClose0(engine);
            }
        }
    }

    /// <summary>
    /// Atomically removes all XGate WFP filters, sublayer, and provider from the Base Filtering Engine.
    /// Returns true if no XGate WFP filters remain.
    /// </summary>
    public static bool Remove(Action<string>? log = null)
    {
        if (!WindowsNetworkCleaner.IsAdministrator()) return false;
        lock (Sync)
        {
            IntPtr engine = IntPtr.Zero;
            bool inTxn = false;
            try
            {
                uint rc = FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out engine);
                if (rc != 0 || engine == IntPtr.Zero) return false;

                rc = FwpmTransactionBegin0(engine, 0);
                if (rc != 0) return false;
                inTxn = true;

                DeleteAllProviderFilters(engine);

                var slKey = SubLayerKey;
                rc = FwpmSubLayerDeleteByKey0(engine, ref slKey);
                if (rc != 0 && rc != FwpESublayerNotFound)
                    log?.Invoke($"[WFP] SubLayer delete warning (0x{rc:X8}).");

                var provKey = ProviderKey;
                rc = FwpmProviderDeleteByKey0(engine, ref provKey);
                if (rc != 0 && rc != FwpEProviderNotFound)
                    log?.Invoke($"[WFP] Provider delete warning (0x{rc:X8}).");

                rc = FwpmTransactionCommit0(engine);
                if (rc != 0) return false;
                inTxn = false;

                return CountActiveFilters(engine) == 0;
            }
            catch (Exception ex)
            {
                log?.Invoke($"[WFP] Remove warning: {ex.Message}");
                return false;
            }
            finally
            {
                if (inTxn && engine != IntPtr.Zero)
                    _ = FwpmTransactionAbort0(engine);
                if (engine != IntPtr.Zero)
                    _ = FwpmEngineClose0(engine);
            }
        }
    }

    private static void EnsureProviderAndSubLayer(IntPtr engine, List<IntPtr> allocs)
    {
        var provider = new FwpmProvider0
        {
            providerKey = ProviderKey,
            displayData = new FwpmDisplayData0
            {
                name = AllocUni("XGate True VPN", allocs),
                description = AllocUni("XGate Native WFP Kill Switch Provider", allocs)
            },
            flags = FwpmProviderFlagPersistent
        };
        uint rc = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
        if (rc != 0 && rc != FwpEAlreadyExists)
            throw new InvalidOperationException($"FwpmProviderAdd0 failed (0x{rc:X8})");

        var subLayer = new FwpmSubLayer0
        {
            subLayerKey = SubLayerKey,
            displayData = new FwpmDisplayData0
            {
                name = AllocUni("XGate Kill Switch Sublayer", allocs),
                description = AllocUni("Fail-closed outbound leak protection sublayer", allocs)
            },
            flags = FwpmSublayerFlagPersistent,
            providerKey = AllocGuid(ProviderKey, allocs),
            weight = 0xFFFF
        };
        rc = FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero);
        if (rc != 0 && rc != FwpEAlreadyExists)
            throw new InvalidOperationException($"FwpmSubLayerAdd0 failed (0x{rc:X8})");
    }

    private static void AddFilter(
        IntPtr engine,
        List<IntPtr> allocs,
        IntPtr providerKeyPtr,
        Guid filterKey,
        Guid layerKey,
        string name,
        uint actionType,
        byte weight,
        FwpmFilterCondition0[] conditions)
    {
        IntPtr condPtr = IntPtr.Zero;
        if (conditions.Length > 0)
        {
            int stride = Marshal.SizeOf<FwpmFilterCondition0>();
            condPtr = Marshal.AllocHGlobal(stride * conditions.Length);
            allocs.Add(condPtr);
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * stride), false);
        }

        var filter = new FwpmFilter0
        {
            filterKey = filterKey,
            displayData = new FwpmDisplayData0
            {
                name = AllocUni(name, allocs),
                description = AllocUni("XGate WFP Kill Switch filter", allocs)
            },
            flags = FwpmFilterFlagPersistent,
            providerKey = providerKeyPtr,
            layerKey = layerKey,
            subLayerKey = SubLayerKey,
            weight = new FwpValue0 { type = FwpUint8, uint8 = weight },
            numFilterConditions = (uint)conditions.Length,
            filterCondition = condPtr,
            action = new FwpmAction0 { type = actionType }
        };

        uint rc = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
        if (rc != 0)
            throw new InvalidOperationException($"FwpmFilterAdd0('{name}') failed (0x{rc:X8})");
    }

    private static int CountActiveFilters(IntPtr engine) => EnumerateProviderFilterIds(engine).Count;

    private static void DeleteAllProviderFilters(IntPtr engine)
    {
        // 1. Delete by deterministic filter keys (guaranteed cleanup even if enumeration is unavailable)
        foreach (var fk in KnownFilterKeys)
        {
            var key = fk;
            _ = FwpmFilterDeleteByKey0(engine, ref key);
        }
        // 2. Also sweep any remaining filters inside our XGate sublayer by enumerated ID
        foreach (var id in EnumerateProviderFilterIds(engine))
            _ = FwpmFilterDeleteById0(engine, id);
    }

    private static List<ulong> EnumerateProviderFilterIds(IntPtr engine)
    {
        var ids = new List<ulong>();
        IntPtr enumHandle = IntPtr.Zero;
        try
        {
            // Pass NULL (IntPtr.Zero) enumTemplate so BFE returns filters across ALL layers cleanly
            // without requiring a single-layer template, then match strictly on XGate's SubLayerKey.
            uint rc = FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out enumHandle);
            if (rc != 0 || enumHandle == IntPtr.Zero) return ids;

            while (true)
            {
                rc = FwpmFilterEnum0(engine, enumHandle, 256, out IntPtr entriesPtr, out uint numReturned);
                if (rc != 0 || numReturned == 0 || entriesPtr == IntPtr.Zero)
                    break;
                try
                {
                    for (int i = 0; i < numReturned; i++)
                    {
                        IntPtr filterPtr = Marshal.ReadIntPtr(entriesPtr, i * IntPtr.Size);
                        if (filterPtr == IntPtr.Zero) continue;
                        var f = Marshal.PtrToStructure<FwpmFilter0>(filterPtr);
                        if (f.subLayerKey == SubLayerKey)
                            ids.Add(f.filterId);
                    }
                }
                finally
                {
                    FwpmFreeMemory0(ref entriesPtr);
                }
            }
        }
        finally
        {
            if (enumHandle != IntPtr.Zero)
                _ = FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }
        return ids;
    }

    private static FwpmFilterCondition0 CondAppId(IntPtr appIdBlob) => new()
    {
        fieldKey = ConditionAleAppId,
        matchType = FwpMatchEqual,
        conditionValue = new FwpValue0 { type = FwpByteBlobType, ptrValue = appIdBlob }
    };

    private static FwpmFilterCondition0 CondRemoteV4Mask(uint addrHostOrder, uint maskHostOrder, List<IntPtr> allocs)
    {
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<FwpV4AddrAndMask>());
        allocs.Add(ptr);
        Marshal.StructureToPtr(new FwpV4AddrAndMask { addr = addrHostOrder, mask = maskHostOrder }, ptr, false);
        return new FwpmFilterCondition0
        {
            fieldKey = ConditionIpRemoteAddress,
            matchType = FwpMatchEqual,
            conditionValue = new FwpValue0 { type = FwpV4AddrMask, ptrValue = ptr }
        };
    }

    private static FwpmFilterCondition0 CondLocalV4Mask(uint addrHostOrder, uint maskHostOrder, List<IntPtr> allocs)
    {
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<FwpV4AddrAndMask>());
        allocs.Add(ptr);
        Marshal.StructureToPtr(new FwpV4AddrAndMask { addr = addrHostOrder, mask = maskHostOrder }, ptr, false);
        return new FwpmFilterCondition0
        {
            fieldKey = ConditionIpLocalAddress,
            matchType = FwpMatchEqual,
            conditionValue = new FwpValue0 { type = FwpV4AddrMask, ptrValue = ptr }
        };
    }

    private static FwpmFilterCondition0 CondRemoteV6LinkLocal(List<IntPtr> allocs)
    {
        // fe80::/10
        var v6 = new FwpV6AddrAndMask { addr = new byte[16], prefixLength = 10 };
        v6.addr[0] = 0xFE;
        v6.addr[1] = 0x80;
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<FwpV6AddrAndMask>());
        allocs.Add(ptr);
        Marshal.StructureToPtr(v6, ptr, false);
        return new FwpmFilterCondition0
        {
            fieldKey = ConditionIpRemoteAddress,
            matchType = FwpMatchEqual,
            conditionValue = new FwpValue0 { type = FwpV6AddrMask, ptrValue = ptr }
        };
    }

    private static FwpmFilterCondition0 CondRemotePort(ushort port) => new()
    {
        fieldKey = ConditionIpRemotePort,
        matchType = FwpMatchEqual,
        conditionValue = new FwpValue0 { type = FwpUint16, uint16 = port }
    };

    private static FwpmFilterCondition0 CondProtocol(byte proto) => new()
    {
        fieldKey = ConditionIpProtocol,
        matchType = FwpMatchEqual,
        conditionValue = new FwpValue0 { type = FwpUint8, uint8 = proto }
    };

    private static FwpmFilterCondition0 CondLoopback() => new()
    {
        fieldKey = ConditionFlags,
        matchType = FwpMatchFlagsAllSet,
        conditionValue = new FwpValue0 { type = FwpUint32, uint32 = FwpConditionFlagIsLoopback }
    };

    private static uint Ipv4ToHostUint(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private static IntPtr AllocUni(string s, List<IntPtr> allocs)
    {
        var ptr = Marshal.StringToHGlobalUni(s);
        allocs.Add(ptr);
        return ptr;
    }

    private static IntPtr AllocGuid(Guid g, List<IntPtr> allocs)
    {
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
        allocs.Add(ptr);
        Marshal.StructureToPtr(g, ptr, false);
        return ptr;
    }

    // ==================== Exact Windows SDK 26100 x64 Struct Layouts ====================

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmDisplayData0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpByteBlob
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpV4AddrAndMask
    {
        public uint addr;
        public uint mask;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpV6AddrAndMask
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] addr;
        public byte prefixLength;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpValue0
    {
        [FieldOffset(0)] public uint type;
        [FieldOffset(8)] public byte uint8;
        [FieldOffset(8)] public ushort uint16;
        [FieldOffset(8)] public uint uint32;
        [FieldOffset(8)] public IntPtr ptrValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmAction0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilterCondition0
    {
        public Guid fieldKey;
        public uint matchType;
        public FwpValue0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmProvider0
    {
        public Guid providerKey;
        public FwpmDisplayData0 displayData;
        public uint flags;
        public FwpByteBlob providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSubLayer0
    {
        public Guid subLayerKey;
        public FwpmDisplayData0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FwpByteBlob providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FwpmFilterContextUnion
    {
        [FieldOffset(0)] public ulong rawContext;
        [FieldOffset(0)] public Guid providerContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilter0
    {
        public Guid filterKey;
        public FwpmDisplayData0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FwpByteBlob providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FwpValue0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FwpmAction0 action;
        public FwpmFilterContextUnion context;
        public IntPtr reserved;
        public ulong filterId;
        public FwpValue0 effectiveWeight;
    }

    // ==================== fwpuclnt.dll P/Invoke ====================

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(
        string? serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FwpmProvider0 provider, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSubLayer0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterEnum0(
        IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);
}
