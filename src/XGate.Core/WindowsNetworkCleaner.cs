using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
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

public sealed record ProtectionLockState(
    WfpLockStatus WfpStatus,
    bool LegacyKillSwitchActive,
    bool Ipv6BlockActive,
    bool StrictRulesActive,
    bool HasPendingNetworkBackup,
    bool FirewallQuerySucceeded = true,
    string? WfpQueryError = null,
    string? FirewallQueryError = null)
{
    public bool KillSwitchProtected => WfpStatus == WfpLockStatus.Protected || LegacyKillSwitchActive;
    public bool IsWfpPartial => WfpStatus == WfpLockStatus.Partial;
    public bool IsWfpUnknown => WfpStatus == WfpLockStatus.Unknown;
    public bool KillSwitchActive => KillSwitchProtected;
    public bool HasUnverifiedOrPartialLock => IsWfpPartial || IsWfpUnknown || !FirewallQuerySucceeded;
    public bool HasAnyLock => KillSwitchProtected || HasUnverifiedOrPartialLock || Ipv6BlockActive || StrictRulesActive || HasPendingNetworkBackup;
}

public sealed class RegistryValueBackup
{
    public bool Existed { get; set; }
    public string Kind { get; set; } = "";
    public string? StringValue { get; set; }
    public string[]? MultiStringValue { get; set; }
    public int? DwordValue { get; set; }
    public long? QwordValue { get; set; }
    public string? Base64BinaryValue { get; set; }
}

public sealed class WindowsNetworkBackup
{
    public long CapturedUnix { get; set; }
    public bool ProxyModified { get; set; }
    public bool StrictModified { get; set; }
    public string? Ipv6BindingAlias { get; set; }
    public bool? Ipv6WasEnabled { get; set; }
    public string? TeredoOriginalState { get; set; }
    public string? IsatapOriginalState { get; set; }
    public string? SixToFourOriginalState { get; set; }
    public Dictionary<string, RegistryValueBackup> HkcuValues { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, RegistryValueBackup> HklmValues { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// Admin-powered Windows network hygiene, backup/restore, IPv6 leak blocking, and kill switch utility.
/// Guarantees XGate backs up pre-existing Windows proxy / DNS / browser policies before changing them
/// and restores the user's exact original settings on disconnect or uninstall.
/// </summary>
public static class WindowsNetworkCleaner
{
    public const string StrictFwPrefix = "XGate-Strict-";
    public const string KillSwitchFwPrefix = "XGate-KillSwitch-";
    public const string Ipv6BlockFwRule = "XGate-IPv6-Block";

    /// <summary>
    /// WFP-valid unicast IPv4 LocalAddress ranges covering every possible physical adapter IP
    /// (RFC1918, CGNAT 100.64/10, APIPA 169.254/16, public IPs) while excluding unspecified 0.0.0.0/8,
    /// loopback 127.0.0.0/8, Wintun 198.18.0.1, and multicast/broadcast 224.0.0.0/4.
    /// </summary>
    public const string NonTunLocalIpv4Expr =
        "'1.0.0.0-126.255.255.255','128.0.0.0-198.18.0.0','198.18.0.2-223.255.255.255'";

    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    private static readonly string[] ProxyEnvNames =
    [
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy"
    ];

    public static string BackupFilePath
    {
        get
        {
            if (IsAdministrator())
            {
                try
                {
                    var dir = CoreUpdater.EnsureAdminOnlyDirectory(
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XGate"));
                    return Path.Combine(dir, "network-backup.json");
                }
                catch { }
            }
            var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XGate");
            Directory.CreateDirectory(fallback);
            return Path.Combine(fallback, "network-backup.json");
        }
    }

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
    /// Strips proxy environment variables from the current XGate process immediately at startup
    /// (does NOT mutate Windows User/Machine registry environment variables).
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
                hkcuEnabled = Convert.ToInt32(k.GetValue("ProxyEnable") ?? 0, CultureInfo.InvariantCulture) != 0;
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
                hklmEnabled = Convert.ToInt32(k.GetValue("ProxyEnable") ?? 0, CultureInfo.InvariantCulture) != 0 ||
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

    // ==================== Settings Backup & Exact Restore ====================

    public static WindowsNetworkBackup LoadOrCreateBackup(string? path = null)
    {
        var file = path ?? BackupFilePath;
        try
        {
            if (File.Exists(file))
            {
                var existing = JsonSerializer.Deserialize<WindowsNetworkBackup>(File.ReadAllText(file));
                if (existing != null) return existing;
            }
        }
        catch { }

        return new WindowsNetworkBackup
        {
            CapturedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };
    }

    public static void SaveBackup(WindowsNetworkBackup backup, string? path = null)
    {
        try
        {
            var file = path ?? BackupFilePath;
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, JsonSerializer.Serialize(backup, IndentedJson));
        }
        catch { }
    }

    private static void SnapshotValue(Dictionary<string, RegistryValueBackup> bag, RegistryKey root, string subKey, string valueName)
    {
        string id = $"{subKey}|{valueName}";
        if (bag.ContainsKey(id)) return; // Never overwrite the pre-XGate baseline!
        try
        {
            using var k = root.OpenSubKey(subKey, writable: false);
            var val = k?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (val == null)
            {
                bag[id] = new RegistryValueBackup { Existed = false };
                return;
            }
            var kind = k!.GetValueKind(valueName);
            bag[id] = new RegistryValueBackup
            {
                Existed = true,
                Kind = kind.ToString(),
                DwordValue = kind == RegistryValueKind.DWord ? Convert.ToInt32(val, CultureInfo.InvariantCulture) : null,
                QwordValue = kind == RegistryValueKind.QWord ? Convert.ToInt64(val, CultureInfo.InvariantCulture) : null,
                Base64BinaryValue = kind == RegistryValueKind.Binary && val is byte[] bytes ? Convert.ToBase64String(bytes) : null,
                MultiStringValue = kind == RegistryValueKind.MultiString && val is string[] arr ? arr : null,
                StringValue = kind is RegistryValueKind.String or RegistryValueKind.ExpandString ? val.ToString() : null
            };
        }
        catch
        {
            bag[id] = new RegistryValueBackup { Existed = false };
        }
    }

    private static List<string> RestoreBagVerified(Dictionary<string, RegistryValueBackup> bag, RegistryKey root, string hiveLabel)
    {
        var failures = new List<string>();
        foreach (var (id, entry) in bag)
        {
            int sep = id.LastIndexOf('|');
            if (sep <= 0) continue;
            string subKey = id[..sep];
            string valueName = id[(sep + 1)..];
            try
            {
                if (!entry.Existed)
                {
                    using var k = root.OpenSubKey(subKey, writable: true);
                    k?.DeleteValue(valueName, throwOnMissingValue: false);
                    using var verifyKey = root.OpenSubKey(subKey, writable: false);
                    if (verifyKey?.GetValue(valueName) != null)
                        failures.Add($"{hiveLabel}\\{subKey}|{valueName} (still exists)");
                }
                else
                {
                    using var k = root.CreateSubKey(subKey);
                    if (k == null)
                    {
                        failures.Add($"{hiveLabel}\\{subKey}|{valueName} (cannot open key)");
                        continue;
                    }
                    if (entry.DwordValue.HasValue && string.Equals(entry.Kind, nameof(RegistryValueKind.DWord), StringComparison.OrdinalIgnoreCase))
                    {
                        k.SetValue(valueName, entry.DwordValue.Value, RegistryValueKind.DWord);
                        var rb = k.GetValue(valueName);
                        if (rb == null || Convert.ToInt32(rb, CultureInfo.InvariantCulture) != entry.DwordValue.Value)
                            failures.Add($"{hiveLabel}\\{subKey}|{valueName} (DWORD mismatch)");
                    }
                    else if (entry.QwordValue.HasValue && string.Equals(entry.Kind, nameof(RegistryValueKind.QWord), StringComparison.OrdinalIgnoreCase))
                    {
                        k.SetValue(valueName, entry.QwordValue.Value, RegistryValueKind.QWord);
                        var rb = k.GetValue(valueName);
                        if (rb == null || Convert.ToInt64(rb, CultureInfo.InvariantCulture) != entry.QwordValue.Value)
                            failures.Add($"{hiveLabel}\\{subKey}|{valueName} (QWORD mismatch)");
                    }
                    else if (!string.IsNullOrEmpty(entry.Base64BinaryValue) && string.Equals(entry.Kind, nameof(RegistryValueKind.Binary), StringComparison.OrdinalIgnoreCase))
                    {
                        var expectedBytes = Convert.FromBase64String(entry.Base64BinaryValue);
                        k.SetValue(valueName, expectedBytes, RegistryValueKind.Binary);
                        var rb = k.GetValue(valueName) as byte[];
                        if (rb == null || !rb.SequenceEqual(expectedBytes))
                            failures.Add($"{hiveLabel}\\{subKey}|{valueName} (Binary mismatch)");
                    }
                    else if (entry.MultiStringValue != null && string.Equals(entry.Kind, nameof(RegistryValueKind.MultiString), StringComparison.OrdinalIgnoreCase))
                    {
                        k.SetValue(valueName, entry.MultiStringValue, RegistryValueKind.MultiString);
                        var rb = k.GetValue(valueName) as string[];
                        if (rb == null || !rb.SequenceEqual(entry.MultiStringValue, StringComparer.Ordinal))
                            failures.Add($"{hiveLabel}\\{subKey}|{valueName} (MultiString mismatch)");
                    }
                    else if (entry.StringValue != null)
                    {
                        var targetKind = string.Equals(entry.Kind, nameof(RegistryValueKind.ExpandString), StringComparison.OrdinalIgnoreCase)
                            ? RegistryValueKind.ExpandString
                            : RegistryValueKind.String;
                        k.SetValue(valueName, entry.StringValue, targetKind);
                        var rb = k.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
                        var actualKind = k.GetValueKind(valueName);
                        if (!string.Equals(rb, entry.StringValue, StringComparison.Ordinal) || actualKind != targetKind)
                            failures.Add($"{hiveLabel}\\{subKey}|{valueName} ({targetKind} mismatch)");
                    }
                }
            }
            catch (Exception ex)
            {
                failures.Add($"{hiveLabel}\\{subKey}|{valueName} ({ex.Message})");
            }
        }
        return failures;
    }

    /// <summary>
    /// Restores pre-XGate Windows network settings and verifies every registry value via read-back.
    /// Retains network-backup.json if any restoration fails so the user can retry without losing their baseline.
    /// Returns true only when all restorations succeeded (or no backup existed).
    /// </summary>
    public static bool RestoreNetworkBackup(Action<string>? log = null, string? path = null)
    {
        var file = path ?? BackupFilePath;
        if (!File.Exists(file)) return true;

        try
        {
            var backup = JsonSerializer.Deserialize<WindowsNetworkBackup>(File.ReadAllText(file));
            var failures = new List<string>();
            if (backup != null)
            {
                failures.AddRange(RestoreBagVerified(backup.HkcuValues, Registry.CurrentUser, "HKCU"));
                if (IsAdministrator())
                {
                    failures.AddRange(RestoreBagVerified(backup.HklmValues, Registry.LocalMachine, "HKLM"));
                }
                else if (backup.HklmValues.Count > 0)
                {
                    failures.Add("HKLM settings require Administrator privileges to restore");
                }

                if (backup.ProxyModified)
                {
                    try
                    {
                        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
                    }
                    catch { }
                }

                if (IsAdministrator())
                {
                    if (!string.IsNullOrWhiteSpace(backup.Ipv6BindingAlias) && backup.Ipv6WasEnabled == true)
                    {
                        var esc = backup.Ipv6BindingAlias.Replace("'", "''");
                        var (rc, outTxt) = RunHiddenSyncWithResult("powershell.exe",
                            $"-NoProfile -NonInteractive -Command \"Enable-NetAdapterBinding -Name '{esc}' -ComponentID ms_tcpip6 -ErrorAction Stop\"");
                        if (rc != 0) failures.Add($"IPv6 binding ({outTxt.Trim()})");
                    }
                    if (!string.IsNullOrWhiteSpace(backup.TeredoOriginalState))
                    {
                        var (rc, _) = RunHiddenSyncWithResult("netsh.exe", $"interface teredo set state {NormalizeNetshTransitionState(backup.TeredoOriginalState)}");
                        if (rc != 0) failures.Add("Teredo state");
                    }
                    if (!string.IsNullOrWhiteSpace(backup.IsatapOriginalState))
                    {
                        var (rc, _) = RunHiddenSyncWithResult("netsh.exe", $"interface isatap set state {NormalizeNetshTransitionState(backup.IsatapOriginalState)}");
                        if (rc != 0) failures.Add("ISATAP state");
                    }
                    if (!string.IsNullOrWhiteSpace(backup.SixToFourOriginalState))
                    {
                        var (rc, _) = RunHiddenSyncWithResult("netsh.exe", $"interface 6to4 set state {NormalizeNetshTransitionState(backup.SixToFourOriginalState)}");
                        if (rc != 0) failures.Add("6to4 state");
                    }
                }
            }

            if (failures.Count > 0)
            {
                log?.Invoke($"[Clean] Partial restore — retained '{file}' for retry. Failed items: {string.Join("; ", failures)}");
                return false;
            }

            try { File.Delete(file); } catch { }
            log?.Invoke("[Clean] Verified & restored original Windows WinINet, WinHTTP, IPv6 transition & browser settings from pre-XGate backup.");
            return true;
        }
        catch (Exception ex)
        {
            log?.Invoke($"[Clean] Backup restore failed (retained '{file}'): {ex.Message}");
            return false;
        }
    }

    private static string NormalizeNetshTransitionState(string raw)
    {
        var s = raw.Trim().ToLowerInvariant();
        return s is "default" or "disabled" or "enabled" or "client" or "enterpriseclient" or "automatic" ? s : "default";
    }

    private static string QueryNetshTransitionState(string subCmd)
    {
        var (rc, output) = RunHiddenSyncWithResult("netsh.exe", $"interface {subCmd} show state");
        if (rc != 0 || string.IsNullOrWhiteSpace(output)) return "default";
        foreach (var line in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var lower = line.Trim().ToLowerInvariant();
            if (lower.Contains("disabled")) return "disabled";
            if (lower.Contains("enterpriseclient")) return "enterpriseclient";
            if (lower.Contains("client")) return "client";
            if (lower.Contains("enabled")) return "enabled";
            if (lower.Contains("automatic")) return "automatic";
            if (lower.Contains("default")) return "default";
        }
        return "default";
    }

    /// <summary>
    /// Temporarily sets Windows WinINet to direct mode for the duration of an active VPN session,
    /// backing up pre-existing HKCU/HKLM proxy &amp; DNS policy keys first so Disconnect restores them exactly.
    /// Does NOT delete user/machine HTTP_PROXY environment variables unless explicitly requested via Diagnostics.
    /// </summary>
    public static void ForceCleanNetwork(bool clearEnvVars = false, bool disableSmhnr = true, bool saveBackup = true, Action<string>? log = null)
    {
        StripProcessProxyEnvironment();
        bool isAdmin = IsAdministrator();

        WindowsNetworkBackup? backup = saveBackup ? LoadOrCreateBackup() : null;
        if (backup != null)
        {
            const string inet = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            const string inetConn = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
            SnapshotValue(backup.HkcuValues, Registry.CurrentUser, inet, "ProxyEnable");
            SnapshotValue(backup.HkcuValues, Registry.CurrentUser, inet, "ProxyServer");
            SnapshotValue(backup.HkcuValues, Registry.CurrentUser, inet, "AutoDetect");
            SnapshotValue(backup.HkcuValues, Registry.CurrentUser, inet, "AutoConfigURL");
            SnapshotValue(backup.HkcuValues, Registry.CurrentUser, inetConn, "DefaultConnectionSettings");
            if (isAdmin)
            {
                SnapshotValue(backup.HklmValues, Registry.LocalMachine, inet, "ProxyEnable");
                SnapshotValue(backup.HklmValues, Registry.LocalMachine, inet, "AutoConfigURL");
                SnapshotValue(backup.HklmValues, Registry.LocalMachine, inetConn, "WinHttpSettings");
                if (disableSmhnr)
                {
                    const string dnsPol = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
                    SnapshotValue(backup.HklmValues, Registry.LocalMachine, dnsPol, "DisableSmartNameResolution");
                    SnapshotValue(backup.HklmValues, Registry.LocalMachine, dnsPol, "EnableMulticast");
                }
            }
            backup.ProxyModified = true;
            SaveBackup(backup);
        }

        // 1. Atomic WinINet Direct Mode (updates BOTH Registry AND Connections\DefaultConnectionSettings)
        try
        {
            SetWinInetDirectMode();
        }
        catch (Exception ex)
        {
            log?.Invoke($"[Clean] WinINet direct option warning: {ex.Message}");
        }

        // 2. Clear HKCU Internet Settings proxy flags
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

        // 3. Broadcast WinINet settings changed + refresh
        try
        {
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }
        catch { }

        // 4. Admin actions: HKLM proxy, WinHTTP, optional explicit env var cleanup, SMHNR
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
                        foreach (var name in ProxyEnvNames.Where(n => uEnv.GetValue(n) != null))
                        {
                            uEnv.DeleteValue(name, throwOnMissingValue: false);
                            changedEnv = true;
                        }
                    }
                }
                catch { }

                try
                {
                    using var mEnv = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", writable: true);
                    if (mEnv != null)
                    {
                        foreach (var name in ProxyEnvNames.Where(n => mEnv.GetValue(n) != null))
                        {
                            mEnv.DeleteValue(name, throwOnMissingValue: false);
                            changedEnv = true;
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
                    dnsKey?.SetValue("EnableMulticast", 0, RegistryValueKind.DWord);
                }
                catch { }
            }
        }

        log?.Invoke("[Clean] Enforced clean direct Windows network (original settings backed up for restore).");
    }

    // ==================== IPv6 Leak Block (All Modes) ====================

    /// <summary>
    private const string NonTunLocalIpv4Com =
        "1.0.0.0-126.255.255.255,128.0.0.0-198.18.0.0,198.18.0.2-223.255.255.255";
    private const int NetFwRuleDirOut = 2;
    private const int NetFwActionBlock = 0;
    private const int NetFwIpProtocolTcp = 6;
    private const int NetFwIpProtocolUdp = 17;
    private const int NetFwIpProtocolAny = 256;
    private const int NetFwProfile2All = 0x7FFFFFFF;

    /// <summary>
    /// Blocks outbound global IPv6 unicast traffic (2000::/3) via Windows Firewall while the IPv4 Wintun
    /// tunnel is active — prevents IPv6 leaks in Global, Bypass IR, and Strict modes without mutating adapter bindings.
    /// Uses in-process HNetCfg.FwPolicy2 COM (~20ms) with in-place update (zero delete-then-recreate gap).
    /// </summary>
    public static bool EnableIpv6LeakBlock(Action<string>? log = null)
    {
        if (!IsAdministrator()) return false;
        if (TryUpsertFirewallRuleCom(
            ruleName: Ipv6BlockFwRule,
            description: "XGate IPv6 Leak Block (blocks outbound 2000::/3 while IPv4 tunnel is active)",
            protocol: NetFwIpProtocolAny,
            remotePorts: null,
            localAddresses: null,
            remoteAddresses: "2000::/3",
            out var comErr))
        {
            log?.Invoke("[IPv6] Enabled outbound IPv6 leak-block firewall rule (2000::/3) via native COM.");
            return true;
        }

        // Safe fallback to PowerShell cmdlet if COM is unavailable on a restricted host.
        string ps =
            $"$ErrorActionPreference='Stop'; " +
            $"$r = Get-NetFirewallRule -Name '{Ipv6BlockFwRule}' -ErrorAction SilentlyContinue; " +
            $"if ($r) {{ Set-NetFirewallRule -Name '{Ipv6BlockFwRule}' -Enabled True -Direction Outbound -Action Block -RemoteAddress '2000::/3' -Profile Any | Out-Null }} " +
            $"else {{ New-NetFirewallRule -Name '{Ipv6BlockFwRule}' -DisplayName 'XGate IPv6 Leak Block' -Direction Outbound -Action Block -RemoteAddress '2000::/3' -Profile Any | Out-Null }}; " +
            $"$chk = Get-NetFirewallRule -Name '{Ipv6BlockFwRule}' | Where-Object {{ $_.Enabled -eq 'True' }}; if (-not $chk) {{ exit 1 }}";
        var (rc, output) = RunHiddenSyncWithResult("powershell.exe", $"-NoProfile -NonInteractive -Command \"{ps}\"", timeoutMs: 8000);
        if (rc == 0)
        {
            log?.Invoke("[IPv6] Enabled outbound IPv6 leak-block firewall rule (2000::/3) for active IPv4 tunnel.");
            return true;
        }
        log?.Invoke($"[IPv6] Warning: failed to add IPv6 leak-block rule (com={comErr}; ps rc={rc}): {output}");
        return false;
    }

    public static void RemoveIpv6LeakBlock()
    {
        if (!IsAdministrator()) return;
        if (!TryRemoveFirewallRulesCom([Ipv6BlockFwRule, "XGate IPv6 Leak Block"], [], out _))
        {
            RunHiddenSync("powershell.exe",
                $"-NoProfile -NonInteractive -Command \"Get-NetFirewallRule -Name '{Ipv6BlockFwRule}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\"",
                timeoutMs: 6000);
        }
        // Clean legacy netsh-named rule if present (fast, <200ms)
        RunHiddenSync("netsh.exe", $"advfirewall firewall delete rule name=\"{Ipv6BlockFwRule}\"");
    }

    // ==================== Firewall Kill Switch ====================

    public static bool EnableKillSwitchForServer(string physicalAlias, string serverIpv4, Action<string>? log = null)
    {
        if (!IPAddress.TryParse(serverIpv4, out var srv) || srv.AddressFamily != AddressFamily.InterNetwork)
            return false;
        return EnableKillSwitchForServers(physicalAlias, [srv], log);
    }

    /// <summary>
    /// Engages or atomically updates a verified ALL-adapter Windows Firewall Kill Switch scoped by
    /// WFP-valid unicast LocalAddress ranges (excluding Wintun 198.18.0.1 and loopback 127.0.0.0/8),
    /// so switching networks (Wi-Fi -> Ethernet -> USB tether) NEVER bypasses the kill switch.
    /// Uses in-place Set-NetFirewallRule when the rule already exists so server switches have ZERO gap.
    /// Returns true ONLY if Get-NetFirewallAddressFilter confirms both LocalAddress and RemoteAddress are active.
    /// </summary>
    public static bool EnableKillSwitchForServers(string? physicalAlias, IEnumerable<IPAddress> allowedServerIps, Action<string>? log = null)
    {
        if (!IsAdministrator()) return false;

        var v4List = allowedServerIps
            .Where(ip => ip.AddressFamily == AddressFamily.InterNetwork)
            .Distinct()
            .ToList();
        if (v4List.Count == 0) return false;

        var ranges = BuildPublicRangesExcluding(v4List);
        var remoteExpr = string.Join(",", ranges.Select(r => $"'{r}'"));
        const string ruleName = $"{KillSwitchFwPrefix}Block-Out";
        string ps =
            $"$ErrorActionPreference='Stop'; " +
            $"$existing = Get-NetFirewallRule -Name '{ruleName}' -ErrorAction SilentlyContinue; " +
            $"if ($existing) {{ " +
            $"  Set-NetFirewallRule -Name '{ruleName}' -Enabled True -Direction Outbound -Action Block -LocalAddress {NonTunLocalIpv4Expr} -RemoteAddress {remoteExpr} -Profile Any | Out-Null " +
            $"}} else {{ " +
            $"  New-NetFirewallRule -Name '{ruleName}' -DisplayName 'XGate Kill Switch Outbound Block' -Direction Outbound -Action Block -LocalAddress {NonTunLocalIpv4Expr} -RemoteAddress {remoteExpr} -Profile Any | Out-Null " +
            $"}}; " +
            $"$af = Get-NetFirewallRule -Name '{ruleName}' | Where-Object {{ $_.Enabled -eq 'True' }} | Get-NetFirewallAddressFilter; " +
            $"if (-not $af -or -not $af.LocalAddress -or -not $af.RemoteAddress) {{ exit 1 }}";
        var (rc, output) = RunHiddenSyncWithResult("powershell.exe", $"-NoProfile -NonInteractive -Command \"{ps}\"", timeoutMs: 10000);
        if (rc == 0)
        {
            var aliasNote = string.IsNullOrWhiteSpace(physicalAlias) ? "all physical adapters" : $"all physical adapters (active: '{physicalAlias}')";
            log?.Invoke($"[KillSwitch] Verified atomic all-adapter firewall kill switch armed across {aliasNote} ({v4List.Count} VPN endpoint IP(s) + LAN/Wintun 198.18.0.1 allowed).");
            return true;
        }

        log?.Invoke($"[KillSwitch] WARNING: failed to arm firewall kill switch (rc={rc}): {output}");
        return false;
    }

    public static bool HasActiveKillSwitchRule() => InspectProtectionLocks().KillSwitchActive;

    /// <summary>
    /// Inspects ALL XGate firewall locks (3-state Native WFP Kill Switch, legacy Windows Firewall Kill Switch,
    /// IPv6 block, Strict DNS/STUN rules) and pre-change network backup state.
    /// </summary>
    public static ProtectionLockState InspectProtectionLocks()
    {
        bool hasBackup = false;
        try { hasBackup = File.Exists(BackupFilePath); } catch { }
        if (!IsAdministrator())
            return new ProtectionLockState(WfpLockStatus.Unknown, false, false, false, hasBackup, FirewallQuerySucceeded: false, WfpQueryError: "Not running as Administrator", FirewallQueryError: "Not running as Administrator");

        var wfp = WfpKillSwitch.QueryStatus();

        // Fast in-process Windows Firewall COM enumeration (~170ms vs ~2800ms spawning powershell Get-NetFirewallRule).
        if (!TryQueryXGateFirewallRulesCom(out var tokens, out var comError))
            return new ProtectionLockState(wfp.Status, false, false, false, hasBackup, FirewallQuerySucceeded: false, WfpQueryError: wfp.Error, FirewallQueryError: comError);

        bool legacyKs = tokens.Any(t => t.Equals($"{KillSwitchFwPrefix}Block-Out", StringComparison.OrdinalIgnoreCase));
        bool v6 = tokens.Any(t => t.Equals(Ipv6BlockFwRule, StringComparison.OrdinalIgnoreCase));
        bool strict = tokens.Any(t => t.StartsWith(StrictFwPrefix, StringComparison.OrdinalIgnoreCase));
        return new ProtectionLockState(wfp.Status, legacyKs, v6, strict, hasBackup, FirewallQuerySucceeded: true, WfpQueryError: wfp.Error, FirewallQueryError: null);
    }

    private static bool TryQueryXGateFirewallRulesCom(out List<string> ruleNames, out string? error)
    {
        ruleNames = [];
        error = null;
        object? fwPolicy = null;
        object? rulesObj = null;
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                ?? throw new InvalidOperationException("HNetCfg.FwPolicy2 COM class unavailable.");
            fwPolicy = Activator.CreateInstance(policyType)
                ?? throw new InvalidOperationException("Failed to instantiate HNetCfg.FwPolicy2.");
            dynamic dynPolicy = fwPolicy;
            rulesObj = dynPolicy.Rules;
            foreach (dynamic rule in (System.Collections.IEnumerable)rulesObj)
            {
                try
                {
                    if (!(bool)rule.Enabled) continue;
                    string name = rule.Name as string ?? "";
                    if (name.StartsWith("XGate-", StringComparison.OrdinalIgnoreCase))
                    {
                        ruleNames.Add(name);
                    }
                    else if (name.Equals("XGate IPv6 Leak Block", StringComparison.OrdinalIgnoreCase))
                    {
                        ruleNames.Add(Ipv6BlockFwRule);
                    }
                    else if (name.Equals("XGate Kill Switch Outbound Block", StringComparison.OrdinalIgnoreCase))
                    {
                        ruleNames.Add($"{KillSwitchFwPrefix}Block-Out");
                    }
                    else if (name.StartsWith("XGate Strict ", StringComparison.OrdinalIgnoreCase))
                    {
                        ruleNames.Add($"{StrictFwPrefix}{name["XGate Strict ".Length..]}");
                    }
                }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule))
                        Marshal.ReleaseComObject(rule);
                }
            }
            return true;
        }
        catch (Exception ex)
        {
            error = $"HNetCfg.FwPolicy2 query failed: {ex.Message}";
            return false;
        }
        finally
        {
            if (rulesObj != null && Marshal.IsComObject(rulesObj))
                Marshal.ReleaseComObject(rulesObj);
            if (fwPolicy != null && Marshal.IsComObject(fwPolicy))
                Marshal.ReleaseComObject(fwPolicy);
        }
    }

    private static bool TryUpsertFirewallRuleCom(
        string ruleName,
        string description,
        int protocol,
        string? remotePorts,
        string? localAddresses,
        string? remoteAddresses,
        out string? error)
    {
        error = null;
        object? fwPolicy = null;
        object? rulesObj = null;
        object? ruleObj = null;
        bool exists = false;
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                ?? throw new InvalidOperationException("HNetCfg.FwPolicy2 COM class unavailable.");
            fwPolicy = Activator.CreateInstance(policyType)
                ?? throw new InvalidOperationException("Failed to instantiate HNetCfg.FwPolicy2.");
            dynamic dynPolicy = fwPolicy;
            rulesObj = dynPolicy.Rules;
            dynamic dynRules = rulesObj;

            try
            {
                ruleObj = dynRules.Item(ruleName);
                exists = ruleObj != null;
            }
            catch (Exception ex) when (ex is FileNotFoundException or COMException)
            {
                exists = false;
            }

            if (!exists)
            {
                var ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule")
                    ?? throw new InvalidOperationException("HNetCfg.FWRule COM class unavailable.");
                ruleObj = Activator.CreateInstance(ruleType)
                    ?? throw new InvalidOperationException("Failed to instantiate HNetCfg.FWRule.");
            }

            dynamic r = ruleObj!;
            r.Name = ruleName;
            r.Description = description;
            r.Grouping = "XGate";
            r.Direction = NetFwRuleDirOut;
            r.Action = NetFwActionBlock;
            r.Protocol = protocol;
            if (!string.IsNullOrWhiteSpace(remotePorts)) r.RemotePorts = remotePorts;
            if (!string.IsNullOrWhiteSpace(localAddresses)) r.LocalAddresses = localAddresses;
            if (!string.IsNullOrWhiteSpace(remoteAddresses)) r.RemoteAddresses = remoteAddresses;
            r.Profiles = NetFwProfile2All;
            r.Enabled = true;

            if (!exists)
                dynRules.Add(ruleObj);

            // Read back and verify all security-relevant properties to confirm BFE committed the exact rule.
            object? verifyObj = dynRules.Item(ruleName);
            try
            {
                if (verifyObj == null)
                    throw new InvalidOperationException($"Rule '{ruleName}' did not read back after upsert.");
                dynamic v = verifyObj;
                if (!(bool)v.Enabled)
                    throw new InvalidOperationException($"Rule '{ruleName}' did not read back as Enabled.");
                if ((int)v.Direction != NetFwRuleDirOut)
                    throw new InvalidOperationException($"Rule '{ruleName}' Direction mismatch ({v.Direction}).");
                if ((int)v.Action != NetFwActionBlock)
                    throw new InvalidOperationException($"Rule '{ruleName}' Action mismatch ({v.Action}).");
                if ((int)v.Protocol != protocol)
                    throw new InvalidOperationException($"Rule '{ruleName}' Protocol mismatch ({v.Protocol}).");
                if ((int)v.Profiles != NetFwProfile2All)
                    throw new InvalidOperationException($"Rule '{ruleName}' Profiles mismatch ({v.Profiles}).");
                if (!string.IsNullOrWhiteSpace(remotePorts) && !FirewallTokenListsEqual(v.RemotePorts as string, remotePorts))
                    throw new InvalidOperationException($"Rule '{ruleName}' RemotePorts mismatch ('{v.RemotePorts}').");
                if (!string.IsNullOrWhiteSpace(localAddresses) && !FirewallTokenListsEqual(v.LocalAddresses as string, localAddresses))
                    throw new InvalidOperationException($"Rule '{ruleName}' LocalAddresses mismatch ('{v.LocalAddresses}').");
                if (!string.IsNullOrWhiteSpace(remoteAddresses) && !FirewallTokenListsEqual(v.RemoteAddresses as string, remoteAddresses))
                    throw new InvalidOperationException($"Rule '{ruleName}' RemoteAddresses mismatch ('{v.RemoteAddresses}').");
            }
            finally
            {
                if (verifyObj != null && !ReferenceEquals(verifyObj, ruleObj) && Marshal.IsComObject(verifyObj))
                    Marshal.ReleaseComObject(verifyObj);
            }
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
        finally
        {
            if (ruleObj != null && Marshal.IsComObject(ruleObj))
                Marshal.ReleaseComObject(ruleObj);
            if (rulesObj != null && Marshal.IsComObject(rulesObj))
                Marshal.ReleaseComObject(rulesObj);
            if (fwPolicy != null && Marshal.IsComObject(fwPolicy))
                Marshal.ReleaseComObject(fwPolicy);
        }
    }

    /// <summary>
    /// Compares comma-separated Windows Firewall port or address lists order- and whitespace-insensitively.
    /// </summary>
    public static bool FirewallTokenListsEqual(string? actual, string? expected)
    {
        if (string.IsNullOrWhiteSpace(expected)) return true;
        if (string.IsNullOrWhiteSpace(actual)) return false;
        static string[] Normalize(string raw) => raw
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .OrderBy(t => t, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var a = Normalize(actual);
        var e = Normalize(expected);
        return a.Length == e.Length && a.Zip(e).All(p => p.First.Equals(p.Second, StringComparison.OrdinalIgnoreCase));
    }

    private static bool TryRemoveFirewallRulesCom(string[] exactNames, string[] prefixes, out string? error)
    {
        error = null;
        object? fwPolicy = null;
        object? rulesObj = null;
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                ?? throw new InvalidOperationException("HNetCfg.FwPolicy2 COM class unavailable.");
            fwPolicy = Activator.CreateInstance(policyType)
                ?? throw new InvalidOperationException("Failed to instantiate HNetCfg.FwPolicy2.");
            dynamic dynPolicy = fwPolicy;
            rulesObj = dynPolicy.Rules;
            dynamic dynRules = rulesObj;

            var toRemove = new List<string>();
            foreach (dynamic rule in (System.Collections.IEnumerable)rulesObj)
            {
                try
                {
                    string name = rule.Name as string ?? "";
                    if (exactNames.Any(e => name.Equals(e, StringComparison.OrdinalIgnoreCase)) ||
                        prefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                    {
                        toRemove.Add(name);
                    }
                }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule))
                        Marshal.ReleaseComObject(rule);
                }
            }

            var failedRemovals = new List<string>();
            foreach (var name in toRemove.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    dynRules.Remove(name);
                }
                catch (FileNotFoundException)
                {
                    // Already removed.
                }
                catch (Exception ex) when (ex is COMException or UnauthorizedAccessException)
                {
                    failedRemovals.Add($"{name}: {ex.Message}");
                }
            }

            // Re-enumerate to positively verify no targeted rule remains active in Windows Firewall.
            var remaining = new List<string>();
            foreach (dynamic rule in (System.Collections.IEnumerable)rulesObj)
            {
                try
                {
                    string name = rule.Name as string ?? "";
                    if (exactNames.Any(e => name.Equals(e, StringComparison.OrdinalIgnoreCase)) ||
                        prefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                    {
                        remaining.Add(name);
                    }
                }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule))
                        Marshal.ReleaseComObject(rule);
                }
            }

            if (failedRemovals.Count > 0 || remaining.Count > 0)
            {
                error = $"Failed removals=[{string.Join("; ", failedRemovals)}], remaining=[{string.Join(", ", remaining.Distinct(StringComparer.OrdinalIgnoreCase))}]";
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
        finally
        {
            if (rulesObj != null && Marshal.IsComObject(rulesObj))
                Marshal.ReleaseComObject(rulesObj);
            if (fwPolicy != null && Marshal.IsComObject(fwPolicy))
                Marshal.ReleaseComObject(fwPolicy);
        }
    }

    /// <summary>
    /// Removes both Native WFP Kill Switch filters and any legacy Windows Firewall Kill Switch rules.
    /// Returns true ONLY if BFE positively confirms WfpLockStatus.Inactive.
    /// </summary>
    public static bool RemoveKillSwitch(Action<string>? log = null)
    {
        if (!IsAdministrator()) return false;
        bool wfpRemoved = WfpKillSwitch.Remove(log);
        if (!TryRemoveFirewallRulesCom(["XGate Kill Switch Outbound Block"], [KillSwitchFwPrefix], out _))
        {
            RunHiddenSync("powershell.exe",
                $"-NoProfile -NonInteractive -Command \"Get-NetFirewallRule -Name '{KillSwitchFwPrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\"",
                timeoutMs: 6000);
        }
        return wfpRemoved;
    }

    public static List<string> BuildPublicRangesExcluding(IPAddress serverIp) =>
        BuildPublicRangesExcluding([serverIp]);

    /// <summary>
    /// Computes public IPv4 ranges excluding RFC1918/loopback/link-local AND one or more VPN server IPv4s.
    /// </summary>
    public static List<string> BuildPublicRangesExcluding(IEnumerable<IPAddress> excludedIps)
    {
        var excluded = excludedIps
            .Where(ip => ip.AddressFamily == AddressFamily.InterNetwork)
            .Select(ip =>
            {
                var b = ip.GetAddressBytes();
                return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            })
            .Distinct()
            .OrderBy(v => v)
            .ToList();

        // Public IPv4 blocks (excluding 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 224+/4)
        (uint Start, uint End)[] baseRanges =
        [
            (0x01000000u, 0x09FFFFFFu), // 1.0.0.0 - 9.255.255.255
            (0x0B000000u, 0x7EFFFFFFu), // 11.0.0.0 - 126.255.255.255
            (0x80000000u, 0xA9FDFFFFu), // 128.0.0.0 - 169.253.255.255
            (0xA9FF0000u, 0xAC0FFFFFu), // 169.255.0.0 - 172.15.255.255
            (0xAC200000u, 0xC0A7FFFFu), // 172.32.0.0 - 192.167.255.255
            (0xC0A90000u, 0xDFFFFFFFu), // 192.169.0.0 - 223.255.255.255
        ];

        var result = new List<string>(baseRanges.Length + excluded.Count);
        foreach (var (baseStart, baseEnd) in baseRanges)
        {
            uint cursor = baseStart;
            foreach (var ip in excluded)
            {
                if (ip < cursor) continue;
                if (ip > baseEnd) break;
                if (ip > cursor)
                    result.Add($"{UintToIp(cursor)}-{UintToIp(ip - 1)}");
                if (ip == uint.MaxValue) { cursor = uint.MaxValue; break; }
                cursor = ip + 1;
            }
            if (cursor <= baseEnd)
                result.Add($"{UintToIp(cursor)}-{UintToIp(baseEnd)}");
        }
        return result;
    }

    private static string UintToIp(uint v) =>
        $"{(v >> 24) & 0xFF}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}";

    // ==================== Strict Privacy Locks (Backed Up & Reversible) ====================

    public static bool EnableStrictPrivacyLocks(string physicalAlias, Action<string>? log = null)
    {
        if (!IsAdministrator()) return false;

        var backup = LoadOrCreateBackup();
        SnapshotStrictKeys(backup);
        if (!string.IsNullOrWhiteSpace(physicalAlias) && backup.Ipv6BindingAlias == null)
        {
            backup.Ipv6BindingAlias = physicalAlias;
            backup.Ipv6WasEnabled = QueryIpv6BindingEnabled(physicalAlias);
        }
        backup.TeredoOriginalState ??= QueryNetshTransitionState("teredo");
        backup.IsatapOriginalState ??= QueryNetshTransitionState("isatap");
        backup.SixToFourOriginalState ??= QueryNetshTransitionState("6to4");
        backup.StrictModified = true;
        SaveBackup(backup);

        // 1. OS DNS leak hardening: SMHNR off + LLMNR off
        try
        {
            using var dnsKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient");
            dnsKey?.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
            dnsKey?.SetValue("EnableMulticast", 0, RegistryValueKind.DWord);
        }
        catch { }

        // 2. Disable Teredo/ISATAP/6to4
        RunHiddenSync("netsh.exe", "interface teredo set state disabled");
        RunHiddenSync("netsh.exe", "interface isatap set state disabled");
        RunHiddenSync("netsh.exe", "interface 6to4 set state disabled");

        // 3. Browser anti-leak policies (backed up above — exact restore on disconnect/uninstall)
        ApplyBrowserAntiLeakPolicies(enable: true, snapshotBackup: false);

        // 4. Batched single PowerShell call: disable IPv6 binding on active physical NIC + arm/update atomic all-adapter Strict firewall rules!
        bool fwOk = ApplyStrictFirewallRules(physicalAlias, disableIpv6OnAlias: true, log: log);
        if (!fwOk)
        {
            log?.Invoke($"[Strict] ERROR: Strict firewall rules failed to arm on '{physicalAlias}' — failing closed!");
            return false;
        }

        RunHiddenSync("ipconfig.exe", "/flushdns");
        log?.Invoke($"[Strict] Anti-Leak Lock verified & enabled on '{physicalAlias}' (original settings backed up for exact restore).");
        return true;
    }

    /// <summary>
    /// Atomically creates or updates the all-adapter Strict DNS/DoT/STUN firewall rules in-place
    /// (zero delete-then-recreate gap) using WFP-valid unicast LocalAddress ranges.
    /// </summary>
    public static bool ApplyStrictFirewallRules(string? physicalAlias = null, bool disableIpv6OnAlias = false, Action<string>? log = null)
    {
        if (!IsAdministrator()) return false;
        if (disableIpv6OnAlias && !string.IsNullOrWhiteSpace(physicalAlias))
        {
            var esc = physicalAlias.Replace("'", "''");
            RunHiddenSync("powershell.exe", $"-NoProfile -NonInteractive -Command \"Disable-NetAdapterBinding -Name '{esc}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue\"", timeoutMs: 8000);
        }

        bool okUdpDns = TryUpsertFirewallRuleCom($"{StrictFwPrefix}DNS-UDP", "XGate Strict DNS UDP Block", NetFwIpProtocolUdp, "53,5353,5355", NonTunLocalIpv4Com, null, out var err1);
        bool okTcpDns = TryUpsertFirewallRuleCom($"{StrictFwPrefix}DNS-TCP", "XGate Strict DNS/DoT TCP Block", NetFwIpProtocolTcp, "53,853", NonTunLocalIpv4Com, null, out var err2);
        bool okStun = TryUpsertFirewallRuleCom($"{StrictFwPrefix}STUN-UDP", "XGate Strict WebRTC STUN Block", NetFwIpProtocolUdp, "3478,3479,5349,19302-19309", NonTunLocalIpv4Com, null, out var err3);
        if (okUdpDns && okTcpDns && okStun)
            return true;

        // Safe fallback to PowerShell cmdlet if any COM rule failed.
        string ps =
            $"$ErrorActionPreference='Stop'; " +
            $"function Set-OrNewRule($n,$d,$proto,$ports) {{ " +
            $"  if (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue) {{ " +
            $"    Set-NetFirewallRule -Name $n -Enabled True -Direction Outbound -Action Block -Protocol $proto -RemotePort $ports -LocalAddress {NonTunLocalIpv4Expr} -Profile Any | Out-Null " +
            $"  }} else {{ " +
            $"    New-NetFirewallRule -Name $n -DisplayName $d -Direction Outbound -Action Block -Protocol $proto -RemotePort $ports -LocalAddress {NonTunLocalIpv4Expr} -Profile Any | Out-Null " +
            $"  }} " +
            $"}}; " +
            $"Set-OrNewRule '{StrictFwPrefix}DNS-UDP' 'XGate Strict DNS UDP Block' 'UDP' @('53','5353','5355'); " +
            $"Set-OrNewRule '{StrictFwPrefix}DNS-TCP' 'XGate Strict DNS/DoT TCP Block' 'TCP' @('53','853'); " +
            $"Set-OrNewRule '{StrictFwPrefix}STUN-UDP' 'XGate Strict WebRTC STUN Block' 'UDP' @('3478','3479','5349','19302-19309'); " +
            $"$cnt = @(Get-NetFirewallRule -Name '{StrictFwPrefix}*' | Where-Object {{ $_.Enabled -eq 'True' }}).Count; if ($cnt -lt 3) {{ exit 1 }}";
        var (rc, output) = RunHiddenSyncWithResult("powershell.exe", $"-NoProfile -NonInteractive -Command \"{ps}\"", timeoutMs: 10000);
        if (rc != 0)
        {
            log?.Invoke($"[Strict] WARNING: failed to apply Strict firewall rules (com={err1 ?? err2 ?? err3}; ps rc={rc}): {output}");
            return false;
        }
        return true;
    }

    public static void DisableStrictPrivacyLocks(string? physicalAlias, bool restoreBrowserPolicies = true, Action<string>? log = null)
    {
        if (!IsAdministrator()) return;
        RemoveStrictFirewallRules();

        if (File.Exists(BackupFilePath))
        {
            RestoreNetworkBackup(log);
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(physicalAlias))
            {
                var esc = physicalAlias.Replace("'", "''");
                RunHiddenSync("powershell.exe", $"-NoProfile -NonInteractive -Command \"Enable-NetAdapterBinding -Name '{esc}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue\"");
            }
            if (restoreBrowserPolicies)
                ApplyBrowserAntiLeakPolicies(enable: false, snapshotBackup: false);
        }

        RunHiddenSync("ipconfig.exe", "/flushdns");
        log?.Invoke("[Strict] Anti-Leak Lock removed (firewall blocks cleared & original settings restored).");
    }

    public static bool CleanupAllOnUninstall(Action<string>? log = null)
    {
        bool ksOk = RemoveKillSwitch(log);
        RemoveIpv6LeakBlock();
        RemoveStrictFirewallRules();
        bool restoreOk = RestoreNetworkBackup(log);
        return ksOk && restoreOk;
    }

    public static void RemoveStrictFirewallRules()
    {
        if (!IsAdministrator()) return;
        try
        {
            if (!TryRemoveFirewallRulesCom(
                ["XGate Strict DNS UDP Block", "XGate Strict DNS/DoT TCP Block", "XGate Strict WebRTC STUN Block"],
                [StrictFwPrefix],
                out _))
            {
                RunHiddenSync("powershell.exe",
                    $"-NoProfile -NonInteractive -Command \"Get-NetFirewallRule -Name '{StrictFwPrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\"",
                    timeoutMs: 6000);
            }
        }
        catch { }
    }

    private static void SnapshotStrictKeys(WindowsNetworkBackup backup)
    {
        const string dnsPol = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
        SnapshotValue(backup.HklmValues, Registry.LocalMachine, dnsPol, "DisableSmartNameResolution");
        SnapshotValue(backup.HklmValues, Registry.LocalMachine, dnsPol, "EnableMulticast");

        foreach (var path in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\BraveSoftware\Brave" })
        {
            SnapshotValue(backup.HklmValues, Registry.LocalMachine, path, "WebRtcIPHandling");
            SnapshotValue(backup.HklmValues, Registry.LocalMachine, path, "DnsOverHttpsMode");
            SnapshotValue(backup.HklmValues, Registry.LocalMachine, path, "QuicAllowed");
        }
        const string edge = @"SOFTWARE\Policies\Microsoft\Edge";
        SnapshotValue(backup.HklmValues, Registry.LocalMachine, edge, "WebRtcLocalhostIpHandling");
        SnapshotValue(backup.HklmValues, Registry.LocalMachine, edge, "DnsOverHttpsMode");
        SnapshotValue(backup.HklmValues, Registry.LocalMachine, edge, "QuicAllowed");

        const string ff = @"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS";
        SnapshotValue(backup.HklmValues, Registry.LocalMachine, ff, "Enabled");
        SnapshotValue(backup.HklmValues, Registry.LocalMachine, ff, "Locked");
    }

    private static bool? QueryIpv6BindingEnabled(string physicalAlias)
    {
        try
        {
            var esc = physicalAlias.Replace("'", "''");
            var psi = new ProcessStartInfo(SystemTools.PowerShellExe,
                $"-NoProfile -NonInteractive -Command \"(Get-NetAdapterBinding -Name '{esc}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled\"")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            StripProxyVars(psi.Environment);
            using var p = Process.Start(psi);
            if (p == null) return null;
            var outTxt = p.StandardOutput.ReadToEnd().Trim();
            p.WaitForExit(3000);
            if (bool.TryParse(outTxt, out var b)) return b;
        }
        catch { }
        return null;
    }

    public static void ApplyBrowserAntiLeakPolicies(bool enable, bool snapshotBackup = true)
    {
        try
        {
            if (enable && snapshotBackup && IsAdministrator())
            {
                var backup = LoadOrCreateBackup();
                SnapshotStrictKeys(backup);
                backup.StrictModified = true;
                SaveBackup(backup);
            }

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
                pszConnection = IntPtr.Zero,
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
                new IntPtr(0xFFFF),
                0x001A,
                IntPtr.Zero,
                "Environment",
                0x0002,
                2000,
                out _);
        }
        catch { }
    }

    private static void RunHiddenSync(string exe, string args, int timeoutMs = 4000)
    {
        _ = RunHiddenSyncWithResult(exe, args, timeoutMs);
    }

    private static (int ExitCode, string Output) RunHiddenSyncWithResult(string exe, string args, int timeoutMs = 4000)
    {
        try
        {
            var psi = new ProcessStartInfo(SystemTools.Resolve(exe), args)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            StripProxyVars(psi.Environment);
            using var p = Process.Start(psi);
            if (p == null) return (-1, "process start failed");
            var oTask = p.StandardOutput.ReadToEndAsync();
            var eTask = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(true); } catch { }
                return (-2, "timeout");
            }
            var combined = (oTask.GetAwaiter().GetResult() + " " + eTask.GetAwaiter().GetResult()).Trim();
            return (p.ExitCode, combined);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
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

    [DllImport("iphlpapi.dll")]
    private static extern int GetBestRoute(uint dwDestAddr, uint dwSourceAddr, out MIB_IPFORWARDROW pBestRoute);
}
