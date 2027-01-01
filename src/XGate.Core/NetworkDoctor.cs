using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace XGate.Core;

public enum DiagnosticSeverity
{
    Pass,
    Warn,
    Fail
}

public sealed class DiagnosticItem
{
    public string Id { get; init; } = "";
    public string Title { get; init; } = "";
    public DiagnosticSeverity Severity { get; init; }
    public string Detail { get; init; } = "";
    public bool CanFix { get; init; }
    public string FixLabel { get; init; } = "Fix";
    public Func<CancellationToken, Task<string>>? FixAsync { get; init; }

    public string BadgeText => Severity switch
    {
        DiagnosticSeverity.Pass => "OK",
        DiagnosticSeverity.Warn => "WARN",
        DiagnosticSeverity.Fail => "FAIL",
        _ => "INFO"
    };
}

public enum VerdictKind
{
    AllHealthy,
    ServerHealthyBrowserIssue,
    UserPcOrIspIssue,
    ServerUnreachable
}

public sealed record DiagnosticVerdict(
    VerdictKind Kind,
    string BadgeEn,
    string TitleEn,
    string TitleFa,
    string ActionEn,
    string ActionFa);

public sealed class DiagnosticReport
{
    public DateTime RunAt { get; init; } = DateTime.Now;
    public List<DiagnosticItem> Items { get; init; } = [];
    public int PassCount => Items.Count(i => i.Severity == DiagnosticSeverity.Pass);
    public int WarnCount => Items.Count(i => i.Severity == DiagnosticSeverity.Warn);
    public int FailCount => Items.Count(i => i.Severity == DiagnosticSeverity.Fail);
    public int FixableCount => Items.Count(i => i.CanFix && i.Severity != DiagnosticSeverity.Pass);

    public DiagnosticVerdict ComputeVerdict(bool isConnected)
    {
        DiagnosticItem? ById(string id) => Items.FirstOrDefault(i => i.Id == id);
        var admin = ById("admin");
        var proxy = ById("proxy");
        var conflicts = ById("conflicts");
        var routes = ById("routes");
        var clock = ById("clock");
        var fw = ById("firewall");
        var ipv6 = ById("ipv6");
        var dns = ById("dns");
        var node = ById("node");
        var exit = ById("exit");
        var gemini = ById("gemini");

        // 1. User PC / Windows / other VPN / ISP local issues FIRST (not server's fault!)
        var pcProblems = new List<string>();
        if (admin?.Severity == DiagnosticSeverity.Fail) pcProblems.Add("Run as Admin");
        if (proxy?.Severity == DiagnosticSeverity.Fail) pcProblems.Add("Stale Windows Proxy");
        if (conflicts?.Severity is DiagnosticSeverity.Fail or DiagnosticSeverity.Warn) pcProblems.Add("Another VPN/conflict open");
        if (routes?.Severity == DiagnosticSeverity.Fail) pcProblems.Add("Broken routes/DNS");
        if (clock?.Severity is DiagnosticSeverity.Fail or DiagnosticSeverity.Warn &&
            (clock?.Detail.Contains("off by", StringComparison.OrdinalIgnoreCase) ?? false)) pcProblems.Add("PC clock wrong");
        if (fw?.Severity == DiagnosticSeverity.Fail) pcProblems.Add("Firewall blocking XGate");
        if (ipv6?.Severity == DiagnosticSeverity.Fail) pcProblems.Add("IPv6 leak");
        if (dns?.Severity == DiagnosticSeverity.Fail && isConnected) pcProblems.Add("DNS leak/poisoning");

        if (pcProblems.Count > 0)
        {
            string list = string.Join(" · ", pcProblems);
            return new DiagnosticVerdict(
                VerdictKind.UserPcOrIspIssue,
                "YOUR PC / SETTINGS",
                $"Your Windows settings caused this ({list}) — NOT the server!",
                "مشکل از تنظیمات ویندوز یا برنامه دیگری است (نه سرور!)",
                "Click 'Fix All' below, close other VPNs if listed, then reconnect.",
                "روی دکمه Fix All بزنید و اگر وی‌پی‌ان دیگری باز است ببندید، سپس دوباره وصل شوید.");
        }

        // 2. Server unreachable or region-flagged by Google
        if (node?.Severity == DiagnosticSeverity.Fail)
        {
            return new DiagnosticVerdict(
                VerdictKind.ServerUnreachable,
                "SERVER / ISP BLOCK",
                "Selected server is unreachable on your internet right now.",
                "این سرور الان روی اینترنت شما جواب نمی‌دهد.",
                "Tap another server in the list (or try Auto-Best). If ALL servers fail, send this report to support.",
                "یک سرور دیگر از لیست بزنید (یا Auto-Best). فقط اگر همه سرورها قطع بودند این گزارش را بفرستید.");
        }

        if (isConnected && (exit?.Severity == DiagnosticSeverity.Fail || gemini?.Severity == DiagnosticSeverity.Fail))
        {
            bool gemGeo = gemini?.Detail.Contains("redirected", StringComparison.OrdinalIgnoreCase) ?? false;
            return new DiagnosticVerdict(
                VerdictKind.ServerUnreachable,
                gemGeo ? "SWITCH SERVER" : "TUNNEL NO REPLY",
                gemGeo ? "Google geo-flagged this server IP for Gemini." : "Connected, but this server is not passing internet/Gemini right now.",
                gemGeo ? "آی‌پی این سرور توسط گوگل محدود شده — سرور را عوض کنید." : "اتصال برقرار است ولی این سرور الان ترافیک عبور نمی‌دهد.",
                "Switch to another server node and re-run diagnosis.",
                "روی یک سرور دیگر بزنید و دوباره تست بگیرید.");
        }

        // 3. Server & Tunnel verified healthy — any Gemini/site complaint is browser/cache/account!
        if (gemini?.Severity == DiagnosticSeverity.Pass && exit?.Severity == DiagnosticSeverity.Pass)
        {
            return new DiagnosticVerdict(
                VerdictKind.ServerHealthyBrowserIssue,
                "SERVER HEALTHY",
                "Server & tunnel are 100% healthy — Gemini answered HTTP 200!",
                "سرور کاملاً سالم است — اگر سایتی باز نمی‌شود مشکل از مرورگر / کش شماست!",
                "Open Incognito, clear google.com cookies, disable browser Secure DNS & extensions, or switch Routing to Strict.",
                "در پنجره ناشناس (Incognito) تست کنید، کش/کوکی گوگل و Secure DNS مرورگر را خاموش کنید یا حالت Strict را بزنید.");
        }

        return new DiagnosticVerdict(
            VerdictKind.AllHealthy,
            FailCount == 0 && WarnCount == 0 ? "HEALTHY" : "CHECK ITEMS",
            FailCount == 0 && WarnCount == 0
                ? "All checks passed!"
                : $"{WarnCount} warning(s) / {FailCount} item(s) need attention.",
            FailCount == 0 && WarnCount == 0
                ? "همه بررسی‌ها سالم هستند!"
                : "موارد علامت‌خورده پایین را بررسی یا Fix All کنید.",
            "If you still have a problem, click 'Copy Report' and send it to support.",
            "اگر هنوز مشکل دارید روی Copy Report بزنید و گزارش را ارسال کنید.");
    }

    private static readonly Regex Ipv4Regex = new(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex Ipv6Regex = new(@"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    public static string RedactSensitiveIps(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        var s = Ipv4Regex.Replace(text, m =>
        {
            // Keep well-known public resolver / localhost / sinkhole diagnostic IPs readable
            var v = m.Value;
            if (v is "1.1.1.1" or "1.0.0.1" or "8.8.8.8" or "8.8.4.4" or "127.0.0.1" or "198.18.0.1" or "198.18.0.2" ||
                v.StartsWith("10.10.34.", StringComparison.Ordinal) || v.StartsWith("10.10.35.", StringComparison.Ordinal))
                return v;
            return "[REDACTED-IP]";
        });
        s = Ipv6Regex.Replace(s, "[REDACTED-IPv6]");
        return s;
    }

    /// <summary>
    /// Builds a Telegram-safe summary report with verdict first and zero subscription URLs, UUIDs,
    /// private keys, or the user's real home IP when disconnected.
    /// </summary>
    public string ToSupportText(string appVersion, bool isConnected, string? activeNodeName, string? exitIp)
    {
        var v = ComputeVerdict(isConnected);
        var safeExit = isConnected ? (exitIp ?? "-") : "[redacted while disconnected]";
        var sb = new StringBuilder();
        sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"XGate Windows v{appVersion} — Report ({RunAt:yyyy-MM-dd HH:mm})");
        sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"VERDICT [{v.BadgeEn}]: {v.TitleEn}");
        sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"نتیجه: {v.TitleFa}");
        sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"State: {(isConnected ? "Connected" : "Disconnected")} | Node: {activeNodeName ?? "-"} | Exit: {safeExit}");
        sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"Score: {PassCount} OK, {WarnCount} Warn, {FailCount} Fail");
        var problems = Items.Where(i => i.Severity != DiagnosticSeverity.Pass).ToList();
        if (problems.Count > 0)
        {
            sb.AppendLine("--- ISSUES ---");
            foreach (var it in problems)
            {
                var detail = isConnected ? it.Detail : RedactSensitiveIps(it.Detail);
                sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"[{it.BadgeText}] {it.Title}: {detail}");
            }
        }
        else
        {
            sb.AppendLine("--- ALL CHECKS PASSED (Issue is likely browser cache/account/extension) ---");
        }
        return sb.ToString();
    }
}

/// <summary>
/// Real, actionable Windows VPN / Xray / TUN / Gemini Network Doctor.
/// Checks actual OS failure modes ("works on phone, broken on PC" &amp; "Gemini won't open")
/// and provides targeted 1-click fixes + full emergency network rescue.
/// </summary>
public static class NetworkDoctor
{
    private static readonly HashSet<string> GeminiBlockedCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "IR", "RU", "BY", "CN", "HK", "CU", "KP", "SY", "VE"
    };

    private static readonly string[] ConflictProcessNames =
    [
        "v2rayN", "v2ray", "nekoray", "nekobox", "nekobox_core",
        "clash", "clash-win64", "Clash for Windows", "Clash Verge", "mihomo",
        "sing-box", "wireguard", "openvpn", "openvpn-gui",
        "warp-svc", "Cloudflare WARP", "psiphon3", "psiphon",
        "Hiddify", "HiddifyNext", "Shadowsocks", "ssr", "IranGate", "WindscribeService"
    ];

    private static readonly string[] ConflictAdapterKeywords =
    [
        "irangate", "sing-tun", "sing", "wireguard", "cloudflarewarp", "warp",
        "openvpn", "tap-windows", "nordlynx", "protonvpn", "mullvad", "windscribe",
        "clash", "mihomo", "nekobox", "v2ray", "tun2socks", "psiphon"
    ];

    public static bool IsIranSinkholeIp(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        if (b[0] == 10 && b[1] == 10 && (b[2] == 34 || b[2] == 35)) return true; // TIC/filtering block page
        if (b[0] == 127 || b[0] == 0) return true;
        return false;
    }

    public static async Task<DiagnosticReport> RunFullDiagnosisAsync(
        TrueVpnEngine engine,
        ServerNode? selectedNode,
        CancellationToken ct = default)
    {
        var items = new List<DiagnosticItem>();
        bool isAdmin = WindowsNetworkCleaner.IsAdministrator();

        // 1. Admin & Core Files
        items.Add(CheckAdminAndFiles(engine.AssetDir, isAdmin));

        // 1b. Core Engine (Xray / tun2socks) & Iran Geo Rules Updates
        items.Add(CheckCoreAndRules(engine.AssetDir));

        // 2. Windows System Proxy / PAC / WinHTTP / Env Pollution
        items.Add(CheckProxyPollution(engine, isAdmin));

        // 3. Conflicting VPN Apps / Zombie Cores / Orphan TUNs
        items.Add(CheckConflictingVpns(engine.AssetDir, isAdmin));

        // 4. Stale Split Routes & Broken Physical Adapter DNS (127.0.0.1 / FakeIP)
        items.Add(CheckStaleRoutesAndAdapterDns(engine.IsConnected, isAdmin));

        // 5. Windows Clock Skew (CRITICAL for VLESS Reality TLS handshake!)
        items.Add(await CheckClockSkewAsync(isAdmin, ct));

        // 6. Windows Firewall Allow Rules
        items.Add(CheckFirewallRules(engine.AssetDir, isAdmin));

        // 7. IPv6 Leak / Teredo / Broken IPv6 (Major Gemini geo-block cause!)
        items.Add(await CheckIpv6LeakAsync(engine.IsConnected, isAdmin, ct));

        // 8. Browser QUIC / DoH Policies (Gemini hanging/leak hint)
        items.Add(CheckBrowserQuicAndDoh(isAdmin));

        // 9. Selected Server Direct TCP Reachability + Geo Assets Age
        items.Add(await CheckSelectedNodeAsync(selectedNode, engine.AssetDir, engine.IsConnected, ct));

        // 10. DNS Poisoning / Sinkhole Check
        items.Add(await CheckDnsHealthAsync(engine.IsConnected, isAdmin, ct));

        // 11. Live Tunnel Exit IP & Country Check
        var (exitItem, exitCountry, exitIp) = await CheckExitIpAndCountryAsync(engine.IsConnected, ct);
        items.Add(exitItem);

        // 12. Real WebRTC / STUN UDP Leak Test (RFC 5389) + Browser WebRTC Policies
        items.Add(await CheckWebRtcStunLeakAsync(engine.IsConnected, engine.ActiveRouteMode, exitIp, isAdmin, ct));

        // 13. Real DNS Leak Probe (whoami.akamai.net) + SMHNR / LLMNR / Browser DoH Policies
        items.Add(await CheckDnsLeakAndOsHardeningAsync(engine.IsConnected, isAdmin, ct));

        // 14. Timezone Leak Hint (sensitive accounts / Strict Mode)
        items.Add(CheckTimezoneHint(engine.IsConnected, engine.ActiveRouteMode));

        // 15. Real Gemini & Google E2E Reachability Test
        items.Add(await CheckGeminiAndGoogleAsync(engine.IsConnected, exitCountry, exitIp, ct));

        return new DiagnosticReport { Items = items };
    }

    /// <summary>
    /// Fast ~2s triage used right under the Connect orb when a connection fails,
    /// telling the user immediately whether it's their PC/VPN/clock or the server.
    /// </summary>
    public static async Task<DiagnosticVerdict> RunQuickTriageAsync(
        TrueVpnEngine engine, ServerNode? node, CancellationToken ct = default)
    {
        bool isAdmin = WindowsNetworkCleaner.IsAdministrator();
        var report = new DiagnosticReport
        {
            Items =
            [
                CheckAdminAndFiles(engine.AssetDir, isAdmin),
                CheckProxyPollution(engine, isAdmin),
                CheckConflictingVpns(engine.AssetDir, isAdmin),
                await CheckClockSkewAsync(isAdmin, ct),
                await CheckSelectedNodeAsync(node, engine.AssetDir, false, ct)
            ]
        };
        return report.ComputeVerdict(isConnected: false);
    }

    public static async Task<string> EmergencyResetNetworkAsync(TrueVpnEngine engine, CancellationToken ct = default)
    {
        var steps = new List<string>();
        try
        {
            if (engine.IsConnected) await engine.DisconnectAsync();
            steps.Add("Disconnected XGate VPN");
        }
        catch { }

        WindowsNetworkCleaner.CleanupAllOnUninstall(engine.Log);
        WindowsNetworkCleaner.ForceCleanNetwork(clearEnvVars: true, disableSmhnr: false, saveBackup: false, log: engine.Log);
        steps.Add("Restored backups, removed XGate firewall rules, and cleared WinINet/PAC/HKLM/WinHTTP/Env proxies");

        if (WindowsNetworkCleaner.IsAdministrator())
        {
            await RunCmdAsync("route.exe", "delete 0.0.0.0 mask 128.0.0.0 198.18.0.2");
            await RunCmdAsync("route.exe", "delete 128.0.0.0 mask 128.0.0.0 198.18.0.2");
            steps.Add("Removed stale split routes");

            try
            {
                var uplink = WindowsNetworkCleaner.GetBestPhysicalUplink(TrueVpnEngine.TunInterfaceName);
                WindowsNetworkCleaner.DisableStrictPrivacyLocks(uplink.Alias, restoreBrowserPolicies: true, log: engine.Log);
                await RunCmdAsync("netsh.exe", $"interface ip set dns name=\"{uplink.Alias}\" source=dhcp");
                steps.Add($"Removed Strict locks, reset DNS on '{uplink.Alias}' to DHCP & restored IPv6 + browser policies");
            }
            catch
            {
                WindowsNetworkCleaner.RemoveStrictFirewallRules();
                WindowsNetworkCleaner.ApplyBrowserAntiLeakPolicies(enable: false);
            }

            await RunCmdAsync("ipconfig.exe", "/flushdns");
            await RunCmdAsync("netsh.exe", "winsock reset catalog");
            steps.Add("Flushed DNS + reset Winsock catalog (reboot recommended if browsers stay stuck)");
        }
        else
        {
            await RunCmdAsync("ipconfig.exe", "/flushdns");
            steps.Add("Flushed DNS (run as Admin for full route/DNS/Winsock repair)");
        }

        return string.Join(" · ", steps);
    }

    private static DiagnosticItem CheckAdminAndFiles(string assetDir, bool isAdmin)
    {
        var missing = new List<string>();
        foreach (var f in new[] { "xray.exe", "tun2socks.exe", "wintun.dll", "geoip.dat", "geosite.dat" })
        {
            if (!File.Exists(Path.Combine(assetDir, f))) missing.Add(f);
        }

        if (!isAdmin)
        {
            return new DiagnosticItem
            {
                Id = "admin",
                Title = "Administrator & Core Files",
                Severity = DiagnosticSeverity.Fail,
                Detail = "Not running as Administrator — Windows won't allow creating the Wintun VPN adapter or repairing routes/DNS. Right-click XGate → Run as administrator."
            };
        }
        if (missing.Count > 0)
        {
            return new DiagnosticItem
            {
                Id = "admin",
                Title = "Administrator & Core Files",
                Severity = DiagnosticSeverity.Fail,
                Detail = $"Missing required core file(s): {string.Join(", ", missing)}. Reinstall XGate."
            };
        }

        // Warn if active Iran geoip/geosite rules are older than 14 days
        var geoAge = GeoDataManager.GetActiveGeoAgeDays(assetDir);
        var geoSummary = GeoDataManager.GetActiveGeoSummary(assetDir);
        if (geoAge > 14)
        {
            return new DiagnosticItem
            {
                Id = "admin",
                Title = "Administrator & Core Files",
                Severity = DiagnosticSeverity.Warn,
                Detail = $"Admin OK, all binaries present. Iran routing database is {geoAge:F0} days old — update to keep new IR servers/CDNs out of the VPN.",
                CanFix = true,
                FixLabel = "Update IR Rules",
                FixAsync = async ct => (await GeoDataManager.RefreshAsync(ct)).Message
            };
        }

        return new DiagnosticItem
        {
            Id = "admin",
            Title = "Administrator & Core Files",
            Severity = DiagnosticSeverity.Pass,
            Detail = $"Running as Administrator; core binaries verified. {geoSummary}."
        };
    }

    private static DiagnosticItem CheckProxyPollution(TrueVpnEngine engine, bool isAdmin)
    {
        var p = WindowsNetworkCleaner.InspectPollution();
        bool winHttpProxy = false;
        try
        {
            var (_, whOut) = RunCmdSync("netsh.exe", "winhttp show proxy");
            if (!whOut.Contains("Direct access", StringComparison.OrdinalIgnoreCase) &&
                whOut.Contains("Proxy Server", StringComparison.OrdinalIgnoreCase))
                winHttpProxy = true;
        }
        catch { }

        if (!p.IsPolluted && !winHttpProxy)
        {
            return new DiagnosticItem
            {
                Id = "proxy",
                Title = "Windows Proxy / PAC / Env Vars",
                Severity = DiagnosticSeverity.Pass,
                Detail = "Clean — no leftover WinINet, PAC, HKLM, WinHTTP, or HTTP_PROXY variables."
            };
        }

        var parts = new List<string>();
        if (p.IsPolluted) parts.Add(p.Summary);
        if (winHttpProxy) parts.Add("WinHTTP proxy active");

        return new DiagnosticItem
        {
            Id = "proxy",
            Title = "Windows Proxy / PAC / Env Vars",
            Severity = DiagnosticSeverity.Fail,
            Detail = $"Stale proxy detected ({string.Join(" + ", parts)}). Browsers & apps will fail with 'connection refused' even when VPN works on phone.",
            CanFix = true,
            FixLabel = "Clean Proxies",
            FixAsync = _ =>
            {
                engine.ForceCleanWindowsNetwork(clearEnvVars: true);
                return Task.FromResult("Cleared WinINet, PAC, WinHTTP, and proxy environment variables.");
            }
        };
    }

    private static DiagnosticItem CheckConflictingVpns(string assetDir, bool isAdmin)
    {
        var conflicts = new List<string>();
        var zombies = new List<Process>();

        foreach (var pn in ConflictProcessNames)
        {
            try
            {
                var found = Process.GetProcessesByName(pn);
                if (found.Length > 0) conflicts.Add(pn);
                foreach (var x in found) x.Dispose();
            }
            catch { }
        }

        // Check for foreign/orphan xray or tun2socks outside our active assetDir
        var unreadableCores = new List<string>();
        foreach (var pn in new[] { "xray", "tun2socks" })
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(pn))
                {
                    string path = "";
                    try { path = p.MainModule?.FileName ?? ""; } catch { }
                    if (string.IsNullOrWhiteSpace(path))
                    {
                        if (isAdmin) zombies.Add(p);
                        else { unreadableCores.Add($"{p.ProcessName}({p.Id})"); p.Dispose(); }
                    }
                    else if (!path.StartsWith(assetDir, StringComparison.OrdinalIgnoreCase) &&
                             !path.StartsWith(CoreUpdater.LocalCoreDir, StringComparison.OrdinalIgnoreCase))
                        zombies.Add(p);
                    else
                        p.Dispose();
                }
            }
            catch { }
        }

        var otherTuns = new List<string>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.Name.StartsWith(TrueVpnEngine.TunInterfaceName, StringComparison.OrdinalIgnoreCase)) continue;
            if (nic.Name.Contains("LightWeight Filter", StringComparison.OrdinalIgnoreCase) ||
                nic.Name.Contains("WinpkFilter", StringComparison.OrdinalIgnoreCase) ||
                nic.Name.Contains("QoS Packet Scheduler", StringComparison.OrdinalIgnoreCase))
                continue;
            string label = $"{nic.Name} {nic.Description}";
            if (ConflictAdapterKeywords.Any(k => label.Contains(k, StringComparison.OrdinalIgnoreCase)))
                otherTuns.Add(nic.Name);
        }

        if (conflicts.Count == 0 && zombies.Count == 0 && otherTuns.Count == 0)
        {
            return new DiagnosticItem
            {
                Id = "conflicts",
                Title = "Conflicting VPNs & Zombie Cores",
                Severity = DiagnosticSeverity.Pass,
                Detail = "No other active VPN apps, TUN adapters, or stray xray/tun2socks processes found."
            };
        }

        var zombieNames = zombies.Select(z => $"{z.ProcessName}({z.Id})").Distinct().ToList();
        var zombiePids = zombies.Select(z => z.Id).ToList();
        foreach (var z in zombies) z.Dispose();

        var desc = new List<string>();
        if (conflicts.Count > 0) desc.Add($"Apps: {string.Join(", ", conflicts.Distinct())}");
        if (otherTuns.Count > 0) desc.Add($"TUNs: {string.Join(", ", otherTuns.Distinct())}");
        if (zombieNames.Count > 0) desc.Add($"Stray cores: {string.Join(", ", zombieNames)}");
        if (unreadableCores.Count > 0) desc.Add($"Elevated cores (run as Admin to verify): {string.Join(", ", unreadableCores)}");

        if (desc.Count == 0)
        {
            return new DiagnosticItem
            {
                Id = "conflicts",
                Title = "Conflicting VPNs & Zombie Cores",
                Severity = DiagnosticSeverity.Pass,
                Detail = "No other active VPN apps, TUN adapters, or stray xray/tun2socks processes found."
            };
        }

        return new DiagnosticItem
        {
            Id = "conflicts",
            Title = "Conflicting VPNs & Zombie Cores",
            Severity = DiagnosticSeverity.Warn,
            Detail = $"Double-VPN conflict detected ({string.Join(" | ", desc)}). Running two VPNs together breaks routing and Gemini. Close other VPNs before connecting XGate.",
            CanFix = zombiePids.Count > 0 && isAdmin,
            FixLabel = "Kill Stray Cores",
            FixAsync = _ =>
            {
                int killed = 0;
                foreach (var pid in zombiePids)
                {
                    try { using var p = Process.GetProcessById(pid); p.Kill(true); killed++; } catch { }
                }
                return Task.FromResult($"Terminated {killed} stray xray/tun2socks process(es). Close any other VPN app UI manually if still open.");
            }
        };
    }

    private static DiagnosticItem CheckStaleRoutesAndAdapterDns(bool isConnected, bool isAdmin)
    {
        var issues = new List<string>();
        bool hasStaleSplitRoute = false;
        string? badDnsAlias = null;

        try
        {
            var (_, rtOut) = RunCmdSync("route.exe", "print 0.0.0.0");
            if (!isConnected && (rtOut.Contains("198.18.0.2") || rtOut.Contains("128.0.0.0")))
            {
                hasStaleSplitRoute = true;
                issues.Add("leftover 198.18.0.2 split default route while disconnected");
            }
        }
        catch { }

        try
        {
            var uplink = WindowsNetworkCleaner.GetBestPhysicalUplink(TrueVpnEngine.TunInterfaceName);
            bool isOtherVpnTun = ConflictAdapterKeywords.Any(k => uplink.Alias.Contains(k, StringComparison.OrdinalIgnoreCase));
            var nic = isOtherVpnTun ? null : NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Name, uplink.Alias, StringComparison.OrdinalIgnoreCase));
            if (nic != null)
            {
                var dnsList = nic.GetIPProperties().DnsAddresses
                    .Where(d => d.AddressFamily == AddressFamily.InterNetwork)
                    .Select(d => d.ToString())
                    .ToList();
                var suspicious = dnsList.Where(d =>
                    d.StartsWith("127.", StringComparison.Ordinal) || d.StartsWith("198.18.", StringComparison.Ordinal) || d.StartsWith("198.19.", StringComparison.Ordinal) ||
                    d.StartsWith("172.19.", StringComparison.Ordinal) || d.StartsWith("172.29.", StringComparison.Ordinal)).ToList();
                if (suspicious.Count > 0)
                {
                    badDnsAlias = uplink.Alias;
                    issues.Add($"adapter '{uplink.Alias}' DNS stuck on dead VPN address ({string.Join(",", suspicious)})");
                }
            }
        }
        catch { }

        if (issues.Count == 0)
        {
            return new DiagnosticItem
            {
                Id = "routes",
                Title = "Routing Table & Adapter DNS",
                Severity = DiagnosticSeverity.Pass,
                Detail = isConnected
                    ? "Active routes clean; physical uplink DNS has no stale loopback/FakeIP entries."
                    : "No leftover VPN routes or dead DNS addresses on your physical adapter."
            };
        }

        return new DiagnosticItem
        {
            Id = "routes",
            Title = "Routing Table & Adapter DNS",
            Severity = DiagnosticSeverity.Fail,
            Detail = $"Found: {string.Join("; ", issues)}. This breaks all websites even when VPN is off.",
            CanFix = isAdmin,
            FixLabel = "Repair Routes & DNS",
            FixAsync = async _ =>
            {
                if (hasStaleSplitRoute)
                {
                    await RunCmdAsync("route.exe", "delete 0.0.0.0 mask 128.0.0.0 198.18.0.2");
                    await RunCmdAsync("route.exe", "delete 128.0.0.0 mask 128.0.0.0 198.18.0.2");
                }
                if (!string.IsNullOrEmpty(badDnsAlias))
                {
                    await RunCmdAsync("netsh.exe", $"interface ip set dns name=\"{badDnsAlias}\" source=dhcp");
                }
                await RunCmdAsync("ipconfig.exe", "/flushdns");
                return "Removed stale routes, reset stuck adapter DNS to DHCP, and flushed DNS cache.";
            }
        };
    }

    private static async Task<DiagnosticItem> CheckClockSkewAsync(bool isAdmin, CancellationToken ct)
    {
        string[] urls = ["https://www.google.com/generate_204", "https://www.cloudflare.com/cdn-cgi/trace", "https://www.microsoft.com"];
        DateTimeOffset? serverTime = null;
        string src = "";

        using var http = CreateDirectHttp(TimeSpan.FromSeconds(5));
        foreach (var u in urls)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Head, u);
                using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
                if (resp.Headers.Date.HasValue)
                {
                    serverTime = resp.Headers.Date.Value;
                    src = new Uri(u).Host;
                    break;
                }
            }
            catch { }
        }

        if (serverTime == null)
        {
            return new DiagnosticItem
            {
                Id = "clock",
                Title = "Windows Clock Sync (Reality TLS)",
                Severity = DiagnosticSeverity.Warn,
                Detail = "Could not compare PC time online (no internet yet). VLESS Reality fails if your clock is off by more than ~30–60 s.",
                CanFix = isAdmin,
                FixLabel = "Sync Clock",
                FixAsync = SyncWindowsClockAsync
            };
        }

        var driftSec = (DateTimeOffset.UtcNow - serverTime.Value).TotalSeconds;
        if (Math.Abs(driftSec) <= 30)
        {
            return new DiagnosticItem
            {
                Id = "clock",
                Title = "Windows Clock Sync (Reality TLS)",
                Severity = DiagnosticSeverity.Pass,
                Detail = $"Clock accurate (drift {driftSec:+0.0;-0.0;0.0}s vs {src})."
            };
        }

        return new DiagnosticItem
        {
            Id = "clock",
            Title = "Windows Clock Sync (Reality TLS)",
            Severity = Math.Abs(driftSec) > 60 ? DiagnosticSeverity.Fail : DiagnosticSeverity.Warn,
            Detail = $"PC clock is off by {driftSec:+0;-0}s vs {src}! VLESS Reality rejects handshakes when clock drift exceeds ~30–60s (works on phone because phones auto-sync).",
            CanFix = isAdmin,
            FixLabel = "Sync Clock",
            FixAsync = SyncWindowsClockAsync
        };
    }

    private static async Task<string> SyncWindowsClockAsync(CancellationToken ct)
    {
        await RunCmdAsync("sc.exe", "config w32time start= auto");
        await RunCmdAsync("net.exe", "start w32time");
        await RunCmdAsync("w32tm.exe", "/config /manualpeerlist:\"time.windows.com,0x8 time.google.com,0x8 pool.ntp.org,0x8\" /syncfromflags:manual /update");
        var (rc, output) = await RunCmdAsync("w32tm.exe", "/resync /force");
        return rc == 0 ? "Windows clock synced via NTP." : $"Clock sync ran (rc={rc}): {output}";
    }

    private static DiagnosticItem CheckCoreAndRules(string assetDir)
    {
        var versions = CoreUpdater.GetVersionsSummary(assetDir);
        var geoSummary = GeoDataManager.GetActiveGeoSummary(assetDir);
        return new DiagnosticItem
        {
            Id = "cores",
            Title = "Core Engines & Iran Rules",
            Severity = DiagnosticSeverity.Pass,
            Detail = $"{versions}. {geoSummary}. Updates check automatically every 7 days (SHA-256 + smoke-test verified).",
            CanFix = true,
            FixLabel = "Update Cores & IR",
            FixAsync = async ct =>
            {
                var (geoOk, geoMsg) = await GeoDataManager.RefreshAsync(ct);
                var coreRes = await CoreUpdater.CheckAndUpdateAllAsync(assetDir, ct: ct);
                return $"IR: {geoMsg} | Cores: {coreRes.Summary}";
            }
        };
    }

    private static DiagnosticItem CheckFirewallRules(string assetDir, bool isAdmin)
    {
        var (_, outXray) = RunCmdSync("netsh.exe", "advfirewall firewall show rule name=\"XGate Xray\"");
        var (_, outTun) = RunCmdSync("netsh.exe", "advfirewall firewall show rule name=\"XGate Tun2Socks\"");
        bool ok = outXray.Contains("Allow", StringComparison.OrdinalIgnoreCase) &&
                  outTun.Contains("Allow", StringComparison.OrdinalIgnoreCase);

        if (ok)
        {
            return new DiagnosticItem
            {
                Id = "firewall",
                Title = "Windows Firewall Rules",
                Severity = DiagnosticSeverity.Pass,
                Detail = "Allow rules active for XGate Xray and XGate Tun2Socks."
            };
        }

        return new DiagnosticItem
        {
            Id = "firewall",
            Title = "Windows Firewall Rules",
            Severity = DiagnosticSeverity.Warn,
            Detail = "Missing firewall allow rule(s) for xray.exe or tun2socks.exe — Defender/firewall can silently drop tunnel traffic.",
            CanFix = isAdmin,
            FixLabel = "Add Rules",
            FixAsync = async _ =>
            {
                string appExe = Path.Combine(assetDir, "XGate.exe");
                string xray = Path.Combine(assetDir, "xray.exe");
                string tun = Path.Combine(assetDir, "tun2socks.exe");
                string updXray = Path.Combine(CoreUpdater.LocalCoreDir, "xray.exe");
                string updTun = Path.Combine(CoreUpdater.LocalCoreDir, "tun2socks.exe");
                await RunCmdAsync("netsh.exe", "advfirewall firewall delete rule name=\"XGate App\"");
                await RunCmdAsync("netsh.exe", "advfirewall firewall delete rule name=\"XGate Xray\"");
                await RunCmdAsync("netsh.exe", "advfirewall firewall delete rule name=\"XGate Tun2Socks\"");
                await RunCmdAsync("netsh.exe", "advfirewall firewall delete rule name=\"XGate Xray Updated\"");
                await RunCmdAsync("netsh.exe", "advfirewall firewall delete rule name=\"XGate Tun2Socks Updated\"");
                if (File.Exists(appExe))
                    await RunCmdAsync("netsh.exe", $"advfirewall firewall add rule name=\"XGate App\" dir=out action=allow program=\"{appExe}\" enable=yes");
                if (File.Exists(xray))
                    await RunCmdAsync("netsh.exe", $"advfirewall firewall add rule name=\"XGate Xray\" dir=out action=allow program=\"{xray}\" enable=yes");
                if (File.Exists(tun))
                {
                    await RunCmdAsync("netsh.exe", $"advfirewall firewall add rule name=\"XGate Tun2Socks\" dir=in action=allow program=\"{tun}\" enable=yes");
                    await RunCmdAsync("netsh.exe", $"advfirewall firewall add rule name=\"XGate Tun2Socks\" dir=out action=allow program=\"{tun}\" enable=yes");
                }
                if (File.Exists(updXray))
                    await RunCmdAsync("netsh.exe", $"advfirewall firewall add rule name=\"XGate Xray Updated\" dir=out action=allow program=\"{updXray}\" enable=yes");
                if (File.Exists(updTun))
                {
                    await RunCmdAsync("netsh.exe", $"advfirewall firewall add rule name=\"XGate Tun2Socks Updated\" dir=in action=allow program=\"{updTun}\" enable=yes");
                    await RunCmdAsync("netsh.exe", $"advfirewall firewall add rule name=\"XGate Tun2Socks Updated\" dir=out action=allow program=\"{updTun}\" enable=yes");
                }
                return "Recreated clean Windows Firewall allow rules for XGate.";
            }
        };
    }

    private static async Task<DiagnosticItem> CheckIpv6LeakAsync(bool isConnected, bool isAdmin, CancellationToken ct)
    {
        var globalV6Nics = new List<string>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            if (string.Equals(nic.Name, TrueVpnEngine.TunInterfaceName, StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                bool hasGlobal = nic.GetIPProperties().UnicastAddresses.Any(u =>
                    u.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                    !u.Address.IsIPv6LinkLocal && !u.Address.IsIPv6Multicast && !IPAddress.IsLoopback(u.Address) &&
                    !u.Address.ToString().StartsWith("fd", StringComparison.OrdinalIgnoreCase) &&
                    !u.Address.ToString().StartsWith("fc", StringComparison.OrdinalIgnoreCase));
                if (hasGlobal) globalV6Nics.Add(nic.Name);
            }
            catch { }
        }

        bool ipv6OutsideLeak = false;
        if (globalV6Nics.Count > 0)
        {
            try
            {
                using var http = CreateDirectHttp(TimeSpan.FromSeconds(3));
                var s = await http.GetStringAsync("https://api6.ipify.org", ct);
                if (IPAddress.TryParse(s.Trim(), out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6)
                    ipv6OutsideLeak = true;
            }
            catch { }
        }

        if (globalV6Nics.Count == 0 && !ipv6OutsideLeak)
        {
            return new DiagnosticItem
            {
                Id = "ipv6",
                Title = "IPv6 Leak Protection",
                Severity = DiagnosticSeverity.Pass,
                Detail = "No global IPv6 address leaking outside the IPv4 VPN tunnel."
            };
        }

        var targetNic = globalV6Nics.FirstOrDefault() ?? "";
        return new DiagnosticItem
        {
            Id = "ipv6",
            Title = "IPv6 Leak Protection",
            Severity = ipv6OutsideLeak ? DiagnosticSeverity.Fail : DiagnosticSeverity.Warn,
            Detail = ipv6OutsideLeak
                ? $"IPv6 traffic is BYPASSING XGate on '{targetNic}'! Chrome/Edge hits Gemini over your real Iran IPv6 → 'not available in your country'."
                : $"Global IPv6 active on '{string.Join(", ", globalV6Nics)}'. Disable IPv6 on the adapter if Gemini shows wrong country or hangs.",
            CanFix = isAdmin && !string.IsNullOrEmpty(targetNic),
            FixLabel = "Disable IPv6 Leak",
            FixAsync = async _ =>
            {
                await RunCmdAsync("netsh.exe", "interface teredo set state disabled");
                await RunCmdAsync("netsh.exe", "interface isatap set state disabled");
                await RunCmdAsync("netsh.exe", "interface 6to4 set state disabled");
                await RunCmdAsync("powershell.exe", $"-NoProfile -NonInteractive -Command \"Disable-NetAdapterBinding -Name '{targetNic.Replace("'", "''")}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue\"");
                await RunCmdAsync("ipconfig.exe", "/flushdns");
                return $"Disabled IPv6 binding on '{targetNic}' + Teredo/ISATAP/6to4 (prevents Gemini IPv6 leak).";
            }
        };
    }

    private static DiagnosticItem CheckBrowserQuicAndDoh(bool isAdmin)
    {
        bool chromeQuicOff = ReadDword(@"SOFTWARE\Policies\Google\Chrome", "QuicAllowed") == 0;
        bool edgeQuicOff = ReadDword(@"SOFTWARE\Policies\Microsoft\Edge", "QuicAllowed") == 0;

        if (chromeQuicOff && edgeQuicOff)
        {
            return new DiagnosticItem
            {
                Id = "quic",
                Title = "Browser QUIC (HTTP/3) Policy",
                Severity = DiagnosticSeverity.Pass,
                Detail = "QUIC disabled in Chrome & Edge (forces clean HTTP/2 TCP over tunnel for Gemini). XGate also blocks UDP:443 in-tunnel."
            };
        }

        return new DiagnosticItem
        {
            Id = "quic",
            Title = "Browser QUIC (HTTP/3) Policy",
            Severity = DiagnosticSeverity.Pass, // Not a failure since Xray now blocks UDP:443 inside the tunnel!
            Detail = "XGate blocks UDP:443 inside Xray so Chrome/Edge auto-fallback to TCP for Gemini. If Gemini still caches a region block, clear browser cookies or open an Incognito window.",
            CanFix = isAdmin,
            FixLabel = "Disable Browser QUIC",
            FixAsync = _ =>
            {
                SetDword(@"SOFTWARE\Policies\Google\Chrome", "QuicAllowed", 0);
                SetDword(@"SOFTWARE\Policies\Microsoft\Edge", "QuicAllowed", 0);
                return Task.FromResult("Set QuicAllowed=0 for Chrome & Edge. Restart your browser to apply.");
            }
        };
    }

    private static async Task<DiagnosticItem> CheckSelectedNodeAsync(ServerNode? node, string assetDir, bool isConnected, CancellationToken ct)
    {
        if (node == null)
        {
            return new DiagnosticItem
            {
                Id = "node",
                Title = "Selected Server Reachability",
                Severity = DiagnosticSeverity.Warn,
                Detail = "No server selected. Paste your subscription link and click Sync first."
            };
        }

        try
        {
            var ips = IPAddress.TryParse(node.Host, out var lit)
                ? [lit]
                : await Dns.GetHostAddressesAsync(node.Host, ct);
            var v4 = ips.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            if (v4 == null)
                return new DiagnosticItem
                {
                    Id = "node",
                    Title = "Selected Server Reachability",
                    Severity = DiagnosticSeverity.Fail,
                    Detail = $"Cannot resolve IPv4 for '{node.Host}'."
                };

            if (NetworkDoctor.IsIranSinkholeIp(v4))
            {
                return new DiagnosticItem
                {
                    Id = "node",
                    Title = "Selected Server Reachability",
                    Severity = DiagnosticSeverity.Fail,
                    Detail = $"ISP DNS poisoned '{node.Host}' → {v4}! Sync subscription again or switch to a numeric IP node."
                };
            }

            using var tcp = new TcpClient();
            using var tCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            tCts.CancelAfter(4000);
            var sw = Stopwatch.StartNew();
            await tcp.ConnectAsync(v4, node.Port, tCts.Token);
            sw.Stop();

            return new DiagnosticItem
            {
                Id = "node",
                Title = "Selected Server Reachability",
                Severity = DiagnosticSeverity.Pass,
                Detail = $"'{node.Name}' ({v4}:{node.Port}) TCP reachable in {sw.ElapsedMilliseconds} ms."
            };
        }
        catch (Exception ex)
        {
            return new DiagnosticItem
            {
                Id = "node",
                Title = "Selected Server Reachability",
                Severity = DiagnosticSeverity.Fail,
                Detail = $"Cannot reach '{node.Name}' ({node.Host}:{node.Port}) — {ex.Message}. Try another node or check ISP filtering."
            };
        }
    }

    private static async Task<DiagnosticItem> CheckDnsHealthAsync(bool isConnected, bool isAdmin, CancellationToken ct)
    {
        try
        {
            var addrs = await Dns.GetHostAddressesAsync("gemini.google.com", ct);
            var v4 = addrs.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
            if (v4.Count == 0)
                return new DiagnosticItem
                {
                    Id = "dns",
                    Title = "DNS Resolution (gemini.google.com)",
                    Severity = DiagnosticSeverity.Fail,
                    Detail = "No IPv4 returned for gemini.google.com.",
                    CanFix = true,
                    FixLabel = "Flush DNS",
                    FixAsync = async _ => { await RunCmdAsync("ipconfig.exe", "/flushdns"); return "Flushed Windows DNS cache."; }
                };

            var bad = v4.Where(IsIranSinkholeIp).ToList();
            if (bad.Count > 0)
            {
                return new DiagnosticItem
                {
                    Id = "dns",
                    Title = "DNS Resolution (gemini.google.com)",
                    Severity = DiagnosticSeverity.Fail,
                    Detail = isConnected
                        ? $"DNS still poisoned ({string.Join(",", bad)})! Your browser/OS is bypassing XGate-VPN DNS. Flush DNS & disable IPv6/Browser Secure DNS."
                        : $"ISP DNS returned block-page IP ({string.Join(",", bad)}) — expected while disconnected. Connect XGate to resolve cleanly via DoH.",
                    CanFix = isAdmin,
                    FixLabel = "Flush DNS & Fix",
                    FixAsync = async _ =>
                    {
                        if (isConnected)
                        {
                            await RunCmdAsync("netsh.exe", $"interface ip set dns name=\"{TrueVpnEngine.TunInterfaceName}\" static 1.1.1.1 validate=no");
                            await RunCmdAsync("netsh.exe", $"interface ip add dns name=\"{TrueVpnEngine.TunInterfaceName}\" 8.8.8.8 index=2 validate=no");
                        }
                        await RunCmdAsync("ipconfig.exe", "/flushdns");
                        return "Reset XGate-VPN DNS to 1.1.1.1/8.8.8.8 and flushed OS DNS cache.";
                    }
                };
            }

            return new DiagnosticItem
            {
                Id = "dns",
                Title = "DNS Resolution (gemini.google.com)",
                Severity = DiagnosticSeverity.Pass,
                Detail = $"Resolved cleanly → {string.Join(", ", v4.Take(2))} (no sinkhole IP)."
            };
        }
        catch (Exception ex)
        {
            return new DiagnosticItem
            {
                Id = "dns",
                Title = "DNS Resolution (gemini.google.com)",
                Severity = DiagnosticSeverity.Fail,
                Detail = $"DNS lookup failed: {ex.Message}",
                CanFix = true,
                FixLabel = "Flush DNS",
                FixAsync = async _ => { await RunCmdAsync("ipconfig.exe", "/flushdns"); return "Flushed Windows DNS cache."; }
            };
        }
    }

    private static async Task<(DiagnosticItem Item, string? Country, string? ExitIp)> CheckExitIpAndCountryAsync(bool isConnected, CancellationToken ct)
    {
        try
        {
            using var http = CreateDirectHttp(TimeSpan.FromSeconds(6));
            var trace = await http.GetStringAsync("https://www.cloudflare.com/cdn-cgi/trace", ct);
            string? ip = null, loc = null;
            foreach (var line in trace.Split('\n'))
            {
                if (line.StartsWith("ip=", StringComparison.Ordinal)) ip = line[3..].Trim();
                if (line.StartsWith("loc=", StringComparison.Ordinal)) loc = line[4..].Trim();
            }

            if (string.IsNullOrEmpty(ip))
                throw new InvalidOperationException("Empty trace response");

            bool blocked = !string.IsNullOrEmpty(loc) && GeminiBlockedCountries.Contains(loc);
            if (!isConnected)
            {
                return (new DiagnosticItem
                {
                    Id = "exit",
                    Title = "Public Exit IP & Country",
                    Severity = blocked ? DiagnosticSeverity.Warn : DiagnosticSeverity.Pass,
                    Detail = $"Currently disconnected — real IP: {ip} ({loc ?? "?"}). Connect XGate to route outside {loc ?? "Iran"}."
                }, loc, ip);
            }

            if (blocked)
            {
                return (new DiagnosticItem
                {
                    Id = "exit",
                    Title = "Public Exit IP & Country",
                    Severity = DiagnosticSeverity.Fail,
                    Detail = $"Connected, BUT exit IP {ip} is in '{loc}' (Gemini-blocked region)! Traffic may be leaking or node is geo-flagged — switch server."
                }, loc, ip);
            }

            return (new DiagnosticItem
            {
                Id = "exit",
                Title = "Public Exit IP & Country",
                Severity = DiagnosticSeverity.Pass,
                Detail = $"Tunnel exit verified: {ip} ({loc ?? "?"}) — Gemini-supported region."
            }, loc, ip);
        }
        catch (Exception ex)
        {
            return (new DiagnosticItem
            {
                Id = "exit",
                Title = "Public Exit IP & Country",
                Severity = isConnected ? DiagnosticSeverity.Fail : DiagnosticSeverity.Warn,
                Detail = $"Could not fetch Cloudflare trace ({ex.Message}). Tunnel may have no outbound access or MTU fragmentation."
            }, null, null);
        }
    }

    private static async Task<DiagnosticItem> CheckGeminiAndGoogleAsync(bool isConnected, string? exitCountry, string? exitIp, CancellationToken ct)
    {
        try
        {
            using var http = CoreHttp.CreateDirectClient(
                TimeSpan.FromSeconds(9),
                allowAutoRedirect: false,
                connectTimeout: TimeSpan.FromSeconds(6));
            http.DefaultRequestHeaders.UserAgent.Clear();
            http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36");

            // 1. Check basic Google 204
            bool g204 = false;
            try
            {
                using var gResp = await http.GetAsync("https://www.gstatic.com/generate_204", ct);
                g204 = (int)gResp.StatusCode is >= 200 and < 400;
            }
            catch { }

            // 2. Check Gemini directly (without following redirect so we catch geo-block redirect cleanly!)
            var sw = Stopwatch.StartNew();
            using var resp = await http.GetAsync("https://gemini.google.com/app", HttpCompletionOption.ResponseHeadersRead, ct);
            sw.Stop();
            int code = (int)resp.StatusCode;
            string loc = resp.Headers.Location?.ToString() ?? "";

            if (code is 200 or 204)
            {
                return new DiagnosticItem
                {
                    Id = "gemini",
                    Title = "Gemini Website Live Check",
                    Severity = DiagnosticSeverity.Pass,
                    Detail = $"Gemini responded HTTP {code} in {sw.ElapsedMilliseconds} ms (exit {exitIp ?? "?"} / {exitCountry ?? "?"}). If your BROWSER still fails, clear Chrome/Edge cookies for google.com, disable browser Secure DNS (Settings → Privacy → Security), or test in Incognito."
                };
            }

            if (code is >= 300 and < 400)
            {
                bool regionFail = loc.Contains("faq", StringComparison.OrdinalIgnoreCase) ||
                                  loc.Contains("unsupported", StringComparison.OrdinalIgnoreCase) ||
                                  loc.Contains("sorry", StringComparison.OrdinalIgnoreCase);
                return new DiagnosticItem
                {
                    Id = "gemini",
                    Title = "Gemini Website Live Check",
                    Severity = regionFail ? DiagnosticSeverity.Fail : DiagnosticSeverity.Pass,
                    Detail = regionFail
                        ? $"Google redirected Gemini to '{loc}' — this server IP ({exitIp} / {exitCountry}) is geo-blocked or captcha-flagged by Google. Switch to another XGate server!"
                        : $"Gemini responded HTTP {code} → {loc} ({sw.ElapsedMilliseconds} ms). Google 204: {(g204 ? "OK" : "Fail")}."
                };
            }

            return new DiagnosticItem
            {
                Id = "gemini",
                Title = "Gemini Website Live Check",
                Severity = DiagnosticSeverity.Fail,
                Detail = $"Gemini returned HTTP {code} (Google 204: {(g204 ? "OK" : "Fail")}). Try another node."
            };
        }
        catch (Exception ex)
        {
            return new DiagnosticItem
            {
                Id = "gemini",
                Title = "Gemini Website Live Check",
                Severity = DiagnosticSeverity.Fail,
                Detail = isConnected
                    ? $"Failed to reach Gemini inside tunnel ({ex.Message}). Run Fix All above (proxy/IPv6/DNS/clock/QUIC), or switch server node."
                    : $"Gemini unreachable while disconnected ({ex.Message}). Connect XGate first, then re-run diagnosis."
            };
        }
    }

    private static async Task<DiagnosticItem> CheckWebRtcStunLeakAsync(
        bool isConnected, VpnRouteMode mode, string? httpExitIp, bool isAdmin, CancellationToken ct)
    {
        bool chromeLocked = string.Equals(ReadString(@"SOFTWARE\Policies\Google\Chrome", "WebRtcIPHandling"), "disable_non_proxied_udp", StringComparison.OrdinalIgnoreCase);
        bool edgeLocked = string.Equals(ReadString(@"SOFTWARE\Policies\Microsoft\Edge", "WebRtcLocalhostIpHandling"), "disable_non_proxied_udp", StringComparison.OrdinalIgnoreCase);
        bool policiesLocked = chromeLocked && edgeLocked;

        string? stunIp = null;
        try
        {
            stunIp = await ProbeStunPublicIpAsync("stun.l.google.com", 19302, ct);
        }
        catch { }

        if (stunIp == null)
        {
            return new DiagnosticItem
            {
                Id = "webrtc",
                Title = "WebRTC / STUN Leak Check",
                Severity = DiagnosticSeverity.Pass,
                Detail = mode == VpnRouteMode.StrictAntiLeak || policiesLocked
                    ? "STUN UDP blocked and browser WebRTC policies locked — 0 WebRTC IP leak."
                    : "STUN UDP did not respond (no UDP leak detected). Enable Strict Anti-Leak mode or lock browsers for sensitive accounts.",
                CanFix = isAdmin && !policiesLocked,
                FixLabel = "Lock WebRTC",
                FixAsync = _ =>
                {
                    WindowsNetworkCleaner.ApplyBrowserAntiLeakPolicies(enable: true);
                    return Task.FromResult("Locked WebRTC (disable_non_proxied_udp), DoH off, and QUIC off in Chrome/Brave/Edge/Firefox. Restart browsers.");
                }
            };
        }

        // Compare STUN IP with HTTP exit IP (handles IPv4 vs IPv4 accurately; if HTTP returned IPv6 while STUN returned IPv4, note cautiously)
        bool bothV4 = IPAddress.TryParse(httpExitIp, out var hIp) && hIp.AddressFamily == AddressFamily.InterNetwork &&
                      IPAddress.TryParse(stunIp, out var sIp) && sIp.AddressFamily == AddressFamily.InterNetwork;
        bool exactMatch = !string.IsNullOrEmpty(httpExitIp) && string.Equals(stunIp, httpExitIp, StringComparison.OrdinalIgnoreCase);

        if (isConnected && bothV4 && !exactMatch)
        {
            return new DiagnosticItem
            {
                Id = "webrtc",
                Title = "WebRTC / STUN Leak Check",
                Severity = DiagnosticSeverity.Fail,
                Detail = $"WEBRTC LEAK! Google STUN sees '{stunIp}' while HTTP exit is '{httpExitIp}'. Switch to Strict Anti-Leak mode or click Lock WebRTC!",
                CanFix = isAdmin,
                FixLabel = "Lock WebRTC",
                FixAsync = _ =>
                {
                    WindowsNetworkCleaner.ApplyBrowserAntiLeakPolicies(enable: true);
                    return Task.FromResult("Locked WebRTC (disable_non_proxied_udp) & DoH off in Chrome/Brave/Edge/Firefox. Switch Routing to Strict Anti-Leak and restart browsers.");
                }
            };
        }

        return new DiagnosticItem
        {
            Id = "webrtc",
            Title = "WebRTC / STUN Leak Check",
            Severity = policiesLocked ? DiagnosticSeverity.Pass : DiagnosticSeverity.Warn,
            Detail = exactMatch
                ? (isConnected
                    ? $"STUN sees VPN exit IP only ({stunIp}). Browser policy locked: {(policiesLocked ? "Yes" : "No (recommended for sensitive accounts)")}."
                    : $"STUN matches HTTP exit ({stunIp}). Browser policy locked: {(policiesLocked ? "Yes" : "No (recommended for sensitive accounts)")}.")
                : $"STUN returned '{stunIp}' (HTTP exit: {httpExitIp ?? "?"}). {(policiesLocked ? "Browser WebRTC locked." : "For sensitive accounts, switch to Strict Anti-Leak or lock browser WebRTC.")}",
            CanFix = isAdmin && !policiesLocked,
            FixLabel = "Lock WebRTC",
            FixAsync = _ =>
            {
                WindowsNetworkCleaner.ApplyBrowserAntiLeakPolicies(enable: true);
                return Task.FromResult("Locked WebRTC, DoH, and QUIC in Chrome/Brave/Edge/Firefox. Restart browsers to apply.");
            }
        };
    }

    /// <summary>
    /// Sends a real RFC 5389 STUN Binding Request over UDP and decodes XOR-MAPPED-ADDRESS (0x0020)
    /// or MAPPED-ADDRESS (0x0001) to detect genuine WebRTC IP leaks.
    /// </summary>
    public static async Task<string?> ProbeStunPublicIpAsync(string host, int port, CancellationToken ct)
    {
        var addrs = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, ct);
        var target = addrs.FirstOrDefault() ?? throw new InvalidOperationException("No IPv4 for STUN host");

        byte[] req = new byte[20];
        req[0] = 0x00; req[1] = 0x01; // Binding Request
        req[2] = 0x00; req[3] = 0x00; // Message length 0
        req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42; // RFC 5389 Magic Cookie
        RandomNumberGenerator.Fill(req.AsSpan(8, 12));

        using var udp = new UdpClient(AddressFamily.InterNetwork);
        using var tCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        tCts.CancelAfter(2500);
        await udp.SendAsync(req, new IPEndPoint(target, port), tCts.Token);
        var res = await udp.ReceiveAsync(tCts.Token);
        var b = res.Buffer;
        if (b.Length < 20) return null;

        int msgLen = (b[2] << 8) | b[3];
        int end = Math.Min(b.Length, 20 + msgLen);
        int off = 20;
        while (off + 4 <= end)
        {
            ushort attrType = (ushort)((b[off] << 8) | b[off + 1]);
            ushort attrLen = (ushort)((b[off + 2] << 8) | b[off + 3]);
            off += 4;
            if (off + attrLen > end) break;

            if (attrType == 0x0020 && attrLen >= 8 && b[off + 1] == 0x01) // XOR-MAPPED-ADDRESS IPv4
            {
                byte[] ipBytes =
                [
                    (byte)(b[off + 4] ^ 0x21),
                    (byte)(b[off + 5] ^ 0x12),
                    (byte)(b[off + 6] ^ 0xA4),
                    (byte)(b[off + 7] ^ 0x42)
                ];
                return new IPAddress(ipBytes).ToString();
            }
            if (attrType == 0x0001 && attrLen >= 8 && b[off + 1] == 0x01) // MAPPED-ADDRESS IPv4
            {
                return new IPAddress(b.AsSpan(off + 4, 4)).ToString();
            }
            off += (attrLen + 3) & ~3; // 4-byte padding
        }
        return null;
    }

    private static async Task<DiagnosticItem> CheckDnsLeakAndOsHardeningAsync(bool isConnected, bool isAdmin, CancellationToken ct)
    {
        bool smhnrOff = ReadDword(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DisableSmartNameResolution") == 1;
        bool llmnrOff = ReadDword(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") == 0;
        bool chromeDohOff = string.Equals(ReadString(@"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode"), "off", StringComparison.OrdinalIgnoreCase);
        bool edgeDohOff = string.Equals(ReadString(@"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode"), "off", StringComparison.OrdinalIgnoreCase);

        string resolverIp = "unreachable";
        try
        {
            var ips = await Dns.GetHostAddressesAsync("whoami.akamai.net", AddressFamily.InterNetwork, ct);
            if (ips.Length > 0) resolverIp = ips[0].ToString();
        }
        catch { }

        var missing = new List<string>();
        if (!smhnrOff) missing.Add("SMHNR");
        if (!llmnrOff) missing.Add("LLMNR");
        if (!chromeDohOff) missing.Add("Chrome-DoH");
        if (!edgeDohOff) missing.Add("Edge-DoH");

        if (missing.Count == 0)
        {
            return new DiagnosticItem
            {
                Id = "dnsleak",
                Title = "DNS Leak & OS Hardening",
                Severity = DiagnosticSeverity.Pass,
                Detail = $"Hardened (SMHNR off, LLMNR off, Chrome/Edge DoH off). Active resolver seen by Akamai: {resolverIp}."
            };
        }

        return new DiagnosticItem
        {
            Id = "dnsleak",
            Title = "DNS Leak & OS Hardening",
            Severity = isConnected ? DiagnosticSeverity.Warn : DiagnosticSeverity.Pass,
            Detail = $"Resolver seen by Akamai: {resolverIp}. Unlocked leak vectors: {string.Join(", ", missing)}. Click Lock DNS & Browsers (or enable Strict Anti-Leak mode) for sensitive connections.",
            CanFix = isAdmin,
            FixLabel = "Lock DNS",
            FixAsync = async _ =>
            {
                using (var dnsKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"))
                {
                    dnsKey?.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
                    dnsKey?.SetValue("EnableMulticast", 0, RegistryValueKind.DWord);
                }
                WindowsNetworkCleaner.ApplyBrowserAntiLeakPolicies(enable: true);
                await RunCmdAsync("ipconfig.exe", "/flushdns");
                return "Disabled SMHNR + LLMNR + Chrome/Brave/Edge/Firefox DoH & locked WebRTC. Restart browsers to apply.";
            }
        };
    }

    private static DiagnosticItem CheckTimezoneHint(bool isConnected, VpnRouteMode mode)
    {
        var tz = TimeZoneInfo.Local;
        bool isIranTz = tz.Id.Contains("Iran", StringComparison.OrdinalIgnoreCase);
        if (isIranTz && mode == VpnRouteMode.StrictAntiLeak)
        {
            return new DiagnosticItem
            {
                Id = "tz",
                Title = "Browser Timezone Fingerprint",
                Severity = DiagnosticSeverity.Warn,
                Detail = $"Windows timezone is '{tz.Id}' (Asia/Tehran). Websites can still read this via JS even with zero IP/DNS/WebRTC leaks. For ultra-sensitive accounts, temporarily match timezone to your server's region."
            };
        }
        return new DiagnosticItem
        {
            Id = "tz",
            Title = "Browser Timezone Fingerprint",
            Severity = DiagnosticSeverity.Pass,
            Detail = $"System timezone: {tz.Id}."
        };
    }

    private static string? ReadString(string subKey, string valueName)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(subKey);
            return k?.GetValue(valueName)?.ToString();
        }
        catch { return null; }
    }

    private static HttpClient CreateDirectHttp(TimeSpan timeout) =>
        CoreHttp.CreateDirectClient(timeout, "XGate-Doctor", UpdateChecker.CurrentVersion, connectTimeout: TimeSpan.FromSeconds(5));

    private static int? ReadDword(string subKey, string valueName)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(subKey);
            var v = k?.GetValue(valueName);
            return v != null ? Convert.ToInt32(v, System.Globalization.CultureInfo.InvariantCulture) : null;
        }
        catch { return null; }
    }

    private static void SetDword(string subKey, string valueName, int val)
    {
        using var k = Registry.LocalMachine.CreateSubKey(subKey);
        k?.SetValue(valueName, val, RegistryValueKind.DWord);
    }

    private static async Task<(int ExitCode, string Output)> RunCmdAsync(string exe, string args)
    {
        var psi = new ProcessStartInfo(SystemTools.Resolve(exe), args)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        WindowsNetworkCleaner.StripProxyVars(psi.Environment);
        using var p = Process.Start(psi)!;
        var o = await p.StandardOutput.ReadToEndAsync();
        var e = await p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        return (p.ExitCode, (o + " " + e).Trim());
    }

    private static (int ExitCode, string Output) RunCmdSync(string exe, string args)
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
            WindowsNetworkCleaner.StripProxyVars(psi.Environment);
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd();
            var e = p.StandardError.ReadToEnd();
            p.WaitForExit(3500);
            return (p.ExitCode, (o + " " + e).Trim());
        }
        catch { return (-1, ""); }
    }
}
