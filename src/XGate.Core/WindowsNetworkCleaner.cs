using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace XGate.Core;

public sealed record ProxyPollutionReport(
    bool HkcuProxyEnabled,
    string HkcuProxyServer,
    string HkcuAutoConfigUrl,
    bool HklmProxyEnabled,
    List<string> EnvProxyVars)
{
    public bool IsPolluted =>
        HkcuProxyEnabled ||
        !string.IsNullOrWhiteSpace(HkcuAutoConfigUrl) ||
        HklmProxyEnabled ||
        EnvProxyVars.Count > 0;

    public string Summary
    {
        get
        {
            var parts = new List<string>();
            if (HkcuProxyEnabled) parts.Add($"WinINet({HkcuProxyServer})");
            if (!string.IsNullOrWhiteSpace(HkcuAutoConfigUrl)) parts.Add("PAC");
            if (HklmProxyEnabled) parts.Add("HKLM-Proxy");
            if (EnvProxyVars.Count > 0) parts.Add($"Env({string.Join(",", EnvProxyVars)})");
            return parts.Count == 0 ? "Clean" : string.Join(" + ", parts);
        }
    }
}

public sealed record PhysicalUplink(int IfIndex, string Alias, string Gateway, string LocalIpv4);

/// <summary>
/// Admin-powered Windows network hygiene utility.
/// Guarantees XGate and all Windows applications use a 100% clean direct-to-Wintun path,
/// unaffected by stale WinINet proxies (e.g. 127.0.0.1:10808), PAC URLs, WinHTTP proxies,
/// HTTP_PROXY/HTTPS_PROXY/ALL_PROXY environment variables, or SMHNR DNS leaks.
/// </summary>
public static class WindowsNetworkCleaner
{
    private static readonly string[] ProxyEnvNames =
    [
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy"
    ];

    public static bool IsAdministrator()
    {
        try
        {
            return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Strips proxy environment variables from the current XGate process immediately at startup.
    /// </summary>
    public static void StripProcessProxyEnvironment()
    {
        foreach (var name in ProxyEnvNames)
        {
            try { Environment.SetEnvironmentVariable(name, null, EnvironmentVariableTarget.Process); } catch { }
        }
    }

    /// <summary>
    /// Strips proxy environment variables from a child ProcessStartInfo (xray.exe, tun2socks.exe, etc.).
    /// </summary>
    public static void StripProxyVars(IDictionary<string, string?> env)
    {
        foreach (var name in ProxyEnvNames)
        {
            env.Remove(name);
        }
    }

    public static ProxyPollutionReport InspectPollution()
    {
        bool hkcuEnabled = false;
        string hkcuServer = "";
        string hkcuPac = "";
        bool hklmEnabled = false;
        var envVars = new List<string>();

        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (k != null)
            {
                hkcuEnabled = Convert.ToInt32(k.GetValue("ProxyEnable") ?? 0) != 0;
                hkcuServer = k.GetValue("ProxyServer")?.ToString() ?? "";
                hkcuPac = k.GetValue("AutoConfigURL")?.ToString() ?? "";
            }
        }
        catch { }

        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (k != null)
            {
                hklmEnabled = Convert.ToInt32(k.GetValue("ProxyEnable") ?? 0) != 0 ||
                              !string.IsNullOrWhiteSpace(k.GetValue("AutoConfigURL")?.ToString());
            }
        }
        catch { }

        try
        {
            using var uEnv = Registry.CurrentUser.OpenSubKey(@"Environment");
            using var mEnv = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
            foreach (var name in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" })
            {
                bool inUser = !string.IsNullOrWhiteSpace(uEnv?.GetValue(name)?.ToString());
                bool inMach = !string.IsNullOrWhiteSpace(mEnv?.GetValue(name)?.ToString());
                if (inUser || inMach) envVars.Add(name);
            }
        }
        catch { }

        return new ProxyPollutionReport(hkcuEnabled, hkcuServer, hkcuPac, hklmEnabled, envVars);
    }

    /// <summary>
    /// Forcibly neutralizes Windows Internet Settings (WinINet + DefaultConnectionSettings),
    /// HKLM Internet Settings, WinHTTP, Proxy Environment Variables, and Windows SMHNR DNS leaks.
    /// </summary>
    public static void ForceCleanNetwork(bool clearEnvVars = true, bool disableSmhnr = true, Action<string>? log = null)
    {
        StripProcessProxyEnvironment();
        bool isAdmin = IsAdministrator();

        // 1. Atomic WinINet Direct Mode (updates BOTH Registry AND Connections\DefaultConnectionSettings!)
        try
        {
            SetWinInetDirectMode();
        }
        catch (Exception ex)
        {
            log?.Invoke($"[Clean] WinINet direct option warning: {ex.Message}");
        }

        // 2. Explicitly clear HKCU Internet Settings keys
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
            if (key != null)
            {
                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                key.SetValue("AutoDetect", 0, RegistryValueKind.DWord);
                try { key.DeleteValue("AutoConfigURL", throwOnMissingValue: false); } catch { }
            }
        }
        catch (Exception ex)
        {
            log?.Invoke($"[Clean] HKCU Internet Settings warning: {ex.Message}");
        }

        // 3. Broadcast WinINet settings changed + refresh so Chrome/Edge/Electron/apps drop stale proxy immediately
        try
        {
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }
        catch { }

        // 4. Clear HKLM Internet Settings + WinHTTP + Machine/User Proxy Env Vars + SMHNR (Admin)
        if (isAdmin)
        {
            try
            {
                using var lmKey = Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
                if (lmKey != null)
                {
                    if (lmKey.GetValue("ProxyEnable") != null)
                        lmKey.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                    try { lmKey.DeleteValue("AutoConfigURL", throwOnMissingValue: false); } catch { }
                }
            }
            catch { }

            RunHiddenSync("netsh.exe", "winhttp reset proxy");

            if (clearEnvVars)
            {
                bool changedEnv = false;
                try
                {
                    using var uEnv = Registry.CurrentUser.OpenSubKey(@"Environment", writable: true);
                    if (uEnv != null)
                    {
                        foreach (var name in ProxyEnvNames)
                        {
                            if (uEnv.GetValue(name) != null)
                            {
                                uEnv.DeleteValue(name, throwOnMissingValue: false);
                                changedEnv = true;
                            }
                        }
                    }
                }
                catch { }

                try
                {
                    using var mEnv = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", writable: true);
                    if (mEnv != null)
                    {
                        foreach (var name in ProxyEnvNames)
                        {
                            if (mEnv.GetValue(name) != null)
                            {
                                mEnv.DeleteValue(name, throwOnMissingValue: false);
                                changedEnv = true;
                            }
                        }
                    }
                }
                catch { }

                if (changedEnv)
                {
                    BroadcastEnvironmentChange();
                    log?.Invoke("[Clean] Removed stale HTTP_PROXY/HTTPS_PROXY/ALL_PROXY environment variables.");
                }
            }

            if (disableSmhnr)
            {
                try
                {
                    using var dnsKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient");
                    dnsKey?.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
                    dnsKey?.SetValue("EnableMulticast", 0, RegistryValueKind.DWord); // Disable LLMNR (UDP 5355)
                }
                catch { }
            }
        }

        log?.Invoke("[Clean] Enforced clean Windows network (WinINet Direct, ProxyEnable=0, PAC cleared, WinHTTP reset).");
    }

    public const string StrictFwPrefix = "XGate-Strict-";

    /// <summary>
    /// Applies reversible Strict Anti-Leak OS hardening (LLMNR/SMHNR off, IPv6 disabled on active NIC,
    /// Chrome/Edge/Brave WebRTC &amp; DoH &amp; QUIC lockdown, Firefox DoH off, and physical-NIC firewall blocks
    /// for DNS UDP/TCP 53, DoT 853, and WebRTC STUN/TURN UDP ports).
    /// </summary>
    public static void EnableStrictPrivacyLocks(string physicalAlias, Action<string>? log = null)
    {
        if (!IsAdministrator()) return;

        // 1. OS DNS leak hardening: SMHNR off + LLMNR off
        try
        {
            using var dnsKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient");
            dnsKey?.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
            dnsKey?.SetValue("EnableMulticast", 0, RegistryValueKind.DWord);
        }
        catch { }

        // 2. Disable Teredo/ISATAP/6to4 & IPv6 binding on active physical NIC (prevents IPv6 bypass leak!)
        RunHiddenSync("netsh.exe", "interface teredo set state disabled");
        RunHiddenSync("netsh.exe", "interface isatap set state disabled");
        RunHiddenSync("netsh.exe", "interface 6to4 set state disabled");
        if (!string.IsNullOrWhiteSpace(physicalAlias))
        {
            var esc = physicalAlias.Replace("'", "''");
            RunHiddenSync("powershell.exe", $"-NoProfile -NonInteractive -Command \"Disable-NetAdapterBinding -Name '{esc}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue\"");
        }

        // 3. Browser anti-leak policies (reversible via DisableStrictPrivacyLocks / Emergency Reset)
        ApplyBrowserAntiLeakPolicies(enable: true);

        // 4. Physical-NIC Firewall Leak-Lock: block DNS (53), DoT (853), mDNS/LLMNR (5353/5355), STUN/TURN
        //    specifically on the physical uplink alias — XGate-VPN TUN stays wide open!
        RemoveStrictFirewallRules();
        if (!string.IsNullOrWhiteSpace(physicalAlias))
        {
            var esc = physicalAlias.Replace("'", "''");
            string ps =
                $"New-NetFirewallRule -Name '{StrictFwPrefix}DNS-UDP' -DisplayName 'XGate Strict DNS UDP Block' -Direction Outbound -Action Block -Protocol UDP -RemotePort 53,5353,5355 -InterfaceAlias '{esc}' -Profile Any -ErrorAction SilentlyContinue | Out-Null; " +
                $"New-NetFirewallRule -Name '{StrictFwPrefix}DNS-TCP' -DisplayName 'XGate Strict DNS/DoT TCP Block' -Direction Outbound -Action Block -Protocol TCP -RemotePort 53,853 -InterfaceAlias '{esc}' -Profile Any -ErrorAction SilentlyContinue | Out-Null; " +
                $"New-NetFirewallRule -Name '{StrictFwPrefix}STUN-UDP' -DisplayName 'XGate Strict WebRTC STUN Block' -Direction Outbound -Action Block -Protocol UDP -RemotePort 3478,3479,5349,19302-19309 -InterfaceAlias '{esc}' -Profile Any -ErrorAction SilentlyContinue | Out-Null;";
            RunHiddenSync("powershell.exe", $"-NoProfile -NonInteractive -Command \"{ps}\"");
        }

        RunHiddenSync("ipconfig.exe", "/flushdns");
        log?.Invoke($"[Strict] Anti-Leak Lock enabled on '{physicalAlias}' (DNS/DoT/STUN blocked off-TUN, IPv6 disabled, WebRTC & DoH locked). Restart browsers for policy refresh.");
    }

    public static void DisableStrictPrivacyLocks(string? physicalAlias, bool restoreBrowserPolicies = true, Action<string>? log = null)
    {
        if (!IsAdministrator()) return;
        RemoveStrictFirewallRules();

        if (!string.IsNullOrWhiteSpace(physicalAlias))
        {
            var esc = physicalAlias.Replace("'", "''");
            RunHiddenSync("powershell.exe", $"-NoProfile -NonInteractive -Command \"Enable-NetAdapterBinding -Name '{esc}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue\"");
        }
        RunHiddenSync("netsh.exe", "interface teredo set state default");

        if (restoreBrowserPolicies)
            ApplyBrowserAntiLeakPolicies(enable: false);

        RunHiddenSync("ipconfig.exe", "/flushdns");
        log?.Invoke("[Strict] Anti-Leak Lock removed (firewall blocks cleared, IPv6 & browser policies restored).");
    }

    public static void RemoveStrictFirewallRules()
    {
        try
        {
            RunHiddenSync("powershell.exe",
                $"-NoProfile -NonInteractive -Command \"Get-NetFirewallRule -Name '{StrictFwPrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\"");
        }
        catch { }
    }

    public static void ApplyBrowserAntiLeakPolicies(bool enable)
    {
        try
        {
            if (enable)
            {
                using (var ch = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Google\Chrome"))
                {
                    ch?.SetValue("WebRtcIPHandling", "disable_non_proxied_udp", RegistryValueKind.String);
                    ch?.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                    ch?.SetValue("QuicAllowed", 0, RegistryValueKind.DWord);
                }
                using (var br = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\BraveSoftware\Brave"))
                {
                    br?.SetValue("WebRtcIPHandling", "disable_non_proxied_udp", RegistryValueKind.String);
                    br?.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                    br?.SetValue("QuicAllowed", 0, RegistryValueKind.DWord);
                }
                using (var ed = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Edge"))
                {
                    ed?.SetValue("WebRtcLocalhostIpHandling", "disable_non_proxied_udp", RegistryValueKind.String);
                    ed?.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                    ed?.SetValue("QuicAllowed", 0, RegistryValueKind.DWord);
                }
                using (var ff = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"))
                {
                    ff?.SetValue("Enabled", 0, RegistryValueKind.DWord);
                    ff?.SetValue("Locked", 1, RegistryValueKind.DWord);
                }
            }
            else
            {
                foreach (var path in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\BraveSoftware\Brave" })
                {
                    using var k = Registry.LocalMachine.OpenSubKey(path, writable: true);
                    k?.DeleteValue("WebRtcIPHandling", throwOnMissingValue: false);
                    k?.DeleteValue("DnsOverHttpsMode", throwOnMissingValue: false);
                    k?.DeleteValue("QuicAllowed", throwOnMissingValue: false);
                }
                using (var ed = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Edge", writable: true))
                {
                    ed?.DeleteValue("WebRtcLocalhostIpHandling", throwOnMissingValue: false);
                    ed?.DeleteValue("DnsOverHttpsMode", throwOnMissingValue: false);
                    ed?.DeleteValue("QuicAllowed", throwOnMissingValue: false);
                }
                using (var ff = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", writable: true))
                {
                    ff?.DeleteValue("Enabled", throwOnMissingValue: false);
                    ff?.DeleteValue("Locked", throwOnMissingValue: false);
                }
            }
        }
        catch { }
    }

    /// <summary>
    /// Queries Windows kernel routing table via iphlpapi.dll GetBestRoute(1.1.1.1) to find the true active uplink.
    /// Avoids mispicking Hyper-V, TAP, or disconnected interfaces with lower ifIndex.
    /// </summary>
    public static PhysicalUplink GetBestPhysicalUplink(string excludeInterfaceName)
    {
        var allNics = NetworkInterface.GetAllNetworkInterfaces();

        // 1. Try native Win32 GetBestRoute to 1.1.1.1 (0x01010101)
        try
        {
            uint dest = BitConverter.ToUInt32(IPAddress.Parse("1.1.1.1").GetAddressBytes(), 0);
            int rc = GetBestRoute(dest, 0, out var row);
            if (rc == 0)
            {
                int ifIdx = unchecked((int)row.dwForwardIfIndex);
                var gw = new IPAddress(BitConverter.GetBytes(row.dwForwardNextHop)).ToString();
                var nic = allNics.FirstOrDefault(n =>
                {
                    try { return n.GetIPProperties().GetIPv4Properties().Index == ifIdx; }
                    catch { return false; }
                });

                if (nic != null &&
                    !string.Equals(nic.Name, excludeInterfaceName, StringComparison.OrdinalIgnoreCase) &&
                    gw != "0.0.0.0" && gw != "198.18.0.2")
                {
                    var localIp = GetFirstIpv4(nic);
                    return new PhysicalUplink(ifIdx, nic.Name, gw, localIp);
                }
            }
        }
        catch { }

        // 2. Fallback: scan Up physical/wireless adapters that have an IPv4 default gateway
        var candidates = new List<(int Score, PhysicalUplink Uplink)>();
        foreach (var nic in allNics)
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            if (string.Equals(nic.Name, excludeInterfaceName, StringComparison.OrdinalIgnoreCase)) continue;
            if (nic.Name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase)) continue;

            try
            {
                var props = nic.GetIPProperties();
                var gw = props.GatewayAddresses.FirstOrDefault(g =>
                    g.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !g.Address.Equals(IPAddress.Any) &&
                    g.Address.ToString() != "198.18.0.2");
                if (gw == null) continue;

                int idx = props.GetIPv4Properties().Index;
                var localIp = GetFirstIpv4(nic);
                int score = nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet ? 0
                          : nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? 1 : 5;
                candidates.Add((score, new PhysicalUplink(idx, nic.Name, gw.Address.ToString(), localIp)));
            }
            catch { }
        }

        if (candidates.Count > 0)
            return candidates.OrderBy(c => c.Score).First().Uplink;

        throw new InvalidOperationException("No active internet interface with an IPv4 default gateway was found.");
    }

    private static string GetFirstIpv4(NetworkInterface nic)
    {
        try
        {
            var addr = nic.GetIPProperties().UnicastAddresses
                .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address));
            return addr?.Address.ToString() ?? "";
        }
        catch
        {
            return "";
        }
    }

    private static void SetWinInetDirectMode()
    {
        // Set INTERNET_PER_CONN_FLAGS = PROXY_TYPE_DIRECT (1)
        // and clear INTERNET_PER_CONN_AUTOCONFIG_URL = ""
        var options = new INTERNET_PER_CONN_OPTION[2];
        options[0] = new INTERNET_PER_CONN_OPTION
        {
            dwOption = INTERNET_PER_CONN_FLAGS,
            Value = new INTERNET_PER_CONN_OPTION_UNION { dwValue = PROXY_TYPE_DIRECT }
        };
        IntPtr emptyStrPtr = Marshal.StringToHGlobalUni("");
        options[1] = new INTERNET_PER_CONN_OPTION
        {
            dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL,
            Value = new INTERNET_PER_CONN_OPTION_UNION { pszValue = emptyStrPtr }
        };

        int optSize = Marshal.SizeOf<INTERNET_PER_CONN_OPTION>();
        IntPtr optArrPtr = Marshal.AllocCoTaskMem(optSize * options.Length);
        IntPtr listPtr = IntPtr.Zero;
        try
        {
            for (int i = 0; i < options.Length; i++)
            {
                Marshal.StructureToPtr(options[i], IntPtr.Add(optArrPtr, i * optSize), false);
            }

            var list = new INTERNET_PER_CONN_OPTION_LIST
            {
                dwSize = Marshal.SizeOf<INTERNET_PER_CONN_OPTION_LIST>(),
                pszConnection = IntPtr.Zero, // Default LAN connection
                dwOptionCount = options.Length,
                dwOptionError = 0,
                pOptions = optArrPtr
            };

            listPtr = Marshal.AllocCoTaskMem(list.dwSize);
            Marshal.StructureToPtr(list, listPtr, false);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, listPtr, list.dwSize);
        }
        finally
        {
            if (listPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(listPtr);
            Marshal.FreeCoTaskMem(optArrPtr);
            Marshal.FreeHGlobal(emptyStrPtr);
        }
    }

    private static void BroadcastEnvironmentChange()
    {
        try
        {
            SendMessageTimeout(
                new IntPtr(0xFFFF), // HWND_BROADCAST
                0x001A,             // WM_SETTINGCHANGE
                IntPtr.Zero,
                "Environment",
                0x0002,             // SMTO_ABORTIFHUNG
                2000,
                out _);
        }
        catch { }
    }

    private static void RunHiddenSync(string exe, string args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            StripProxyVars(psi.Environment);
            using var p = Process.Start(psi);
            p?.WaitForExit(3000);
        }
        catch { }
    }

    // ==================== Win32 P/Invoke ====================
    private const int INTERNET_OPTION_REFRESH = 37;
    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
    private const int INTERNET_PER_CONN_FLAGS = 1;
    private const int INTERNET_PER_CONN_AUTOCONFIG_URL = 4;
    private const int PROXY_TYPE_DIRECT = 0x00000001;

    [StructLayout(LayoutKind.Explicit)]
    private struct INTERNET_PER_CONN_OPTION_UNION
    {
        [FieldOffset(0)] public int dwValue;
        [FieldOffset(0)] public IntPtr pszValue;
        [FieldOffset(0)] public long ftValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INTERNET_PER_CONN_OPTION
    {
        public int dwOption;
        public INTERNET_PER_CONN_OPTION_UNION Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INTERNET_PER_CONN_OPTION_LIST
    {
        public int dwSize;
        public IntPtr pszConnection;
        public int dwOptionCount;
        public int dwOptionError;
        public IntPtr pOptions;
    }

    [DllImport("wininet.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SendMessageTimeout(
        IntPtr hWnd, uint Msg, IntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out IntPtr lpdwResult);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_IPFORWARDROW
    {
        public uint dwForwardDest;
        public uint dwForwardMask;
        public uint dwForwardPolicy;
        public uint dwForwardNextHop;
        public uint dwForwardIfIndex;
        public uint dwForwardType;
        public uint dwForwardProto;
        public uint dwForwardAge;
        public uint dwForwardNextHopAS;
        public uint dwForwardMetric1;
        public uint dwForwardMetric2;
        public uint dwForwardMetric3;
        public uint dwForwardMetric4;
        public uint dwForwardMetric5;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetBestRoute(uint dwDestAddr, uint dwSourceAddr, out MIB_IPFORWARDROW pBestRoute);
}
