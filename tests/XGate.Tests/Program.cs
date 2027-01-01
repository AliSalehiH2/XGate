using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using XGate.Core;

int passed = 0;

void Assert(bool cond, string msg)
{
    if (!cond) throw new Exception("ASSERT FAILED: " + msg);
    Console.WriteLine("  [PASS] " + msg);
    passed++;
}

async Task AssertThrowsAsync<TEx>(Func<Task> action, string msg) where TEx : Exception
{
    try
    {
        await action();
    }
    catch (TEx)
    {
        Console.WriteLine("  [PASS] " + msg);
        passed++;
        return;
    }
    throw new Exception($"ASSERT FAILED (expected {typeof(TEx).Name}): {msg}");
}

void AssertThrows<TEx>(Action action, string msg) where TEx : Exception
{
    try
    {
        action();
    }
    catch (TEx)
    {
        Console.WriteLine("  [PASS] " + msg);
        passed++;
        return;
    }
    throw new Exception($"ASSERT FAILED (expected {typeof(TEx).Name}): {msg}");
}

var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
var srcDir = Path.Combine(repoRoot, "src");
var assetDir = Path.Combine(repoRoot, "assets");
var xrayExe = Path.Combine(assetDir, "xray.exe");

Console.WriteLine("=== 1. Security Invariants (Zero TLS Bypasses & Admin-Only Core Dir) ===");
if (Directory.Exists(srcDir))
{
    var csFiles = Directory.GetFiles(srcDir, "*.cs", SearchOption.AllDirectories)
        .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") &&
                    !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"))
        .ToList();
    Assert(csFiles.Count >= 10, $"Scanned {csFiles.Count} C# source files in src/");

    foreach (var f in csFiles)
    {
        var txt = File.ReadAllText(f);
        Assert(!txt.Contains("RemoteCertificateValidationCallback", StringComparison.Ordinal),
            $"Zero RemoteCertificateValidationCallback in {Path.GetFileName(f)}");
        Assert(!txt.Contains("DangerousAcceptAnyServerCertificateValidator", StringComparison.Ordinal),
            $"Zero DangerousAcceptAnyServerCertificateValidator in {Path.GetFileName(f)}");
    }

    var coreUpdaterSrc = File.ReadAllText(Path.Combine(srcDir, "XGate.Core", "CoreUpdater.cs"));
    Assert(!coreUpdaterSrc.Contains("SpecialFolder.LocalApplicationData", StringComparison.Ordinal),
        "CoreUpdater never uses user-writable %LOCALAPPDATA%");
}

Assert(CoreUpdater.LocalCoreDir.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), StringComparison.OrdinalIgnoreCase),
    $"CoreUpdater.LocalCoreDir resides under ProgramData: {CoreUpdater.LocalCoreDir}");
Assert(!CoreUpdater.IsDirectoryAdminLocked(Path.GetTempPath()),
    "IsDirectoryAdminLocked rejects user-writable %TEMP%");

Console.WriteLine("\n=== 2. SubscriptionParser Security, Ports & Protocol Parsing ===");
await AssertThrowsAsync<InvalidOperationException>(
    () => SubscriptionParser.FetchAndParseAsync("http://example.com/sub/demo"),
    "Plain http:// subscription URL is blocked by default");

// Invalid ports must be rejected across ALL 4 protocols
Assert(SubscriptionParser.TryParseUri("vless://00000000-0000-0000-0000-000000000000@example.com:0?security=tls#bad") == null, "VLESS port 0 rejected");
Assert(SubscriptionParser.TryParseUri("vless://00000000-0000-0000-0000-000000000000@example.com:70000?security=tls#bad") == null, "VLESS port 70000 rejected");
Assert(SubscriptionParser.TryParseUri("trojan://secret@example.com:0#bad") == null, "Trojan port 0 rejected");
Assert(SubscriptionParser.TryParseUri("trojan://secret@example.com:65536#bad") == null, "Trojan port 65536 rejected");

var ssUser = Convert.ToBase64String(Encoding.UTF8.GetBytes("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==:BBBBBBBBBBBBBBBBBBBBBB=="));
Assert(SubscriptionParser.TryParseUri($"ss://{ssUser}@198.51.100.1:0#bad") == null, "Shadowsocks port 0 rejected");
Assert(SubscriptionParser.TryParseUri($"ss://{ssUser}@198.51.100.1:65536#bad") == null, "Shadowsocks port 65536 rejected");
Assert(SubscriptionParser.TryParseUri($"ss://{ssUser}@198.51.100.1:-5#bad") == null, "Shadowsocks negative port rejected");

var badVmessJson = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"v":"2","ps":"bad","add":"198.51.100.1","port":"70000","id":"00000000-0000-0000-0000-000000000000"}"""));
Assert(SubscriptionParser.TryParseUri($"vmess://{badVmessJson}") == null, "VMess port 70000 rejected");

// Valid protocol parsing
var ssNode = SubscriptionParser.TryParseUri($"ss://{ssUser}@198.51.100.1:2053#SS-MultiColon");
Assert(ssNode != null && ssNode.Protocol == ProxyProtocol.Shadowsocks && ssNode.Port == 2053 &&
       ssNode.SsMethod == "2022-blake3-aes-128-gcm" && ssNode.UuidOrPassword == "AAAAAAAAAAAAAAAAAAAAAA==:BBBBBBBBBBBBBBBBBBBBBB==",
    "SS-2022 multi-colon key parsed cleanly");

var ssPluginNode = SubscriptionParser.TryParseUri($"ss://{ssUser}@198.51.100.1:2053/?plugin=v2ray-plugin%3Btls#SS-Plugin");
Assert(ssPluginNode != null && ssPluginNode.SsPlugin.Contains("v2ray-plugin", StringComparison.OrdinalIgnoreCase),
    "Shadowsocks SIP003 plugin parameter preserved (not silently dropped)");

var huNode = SubscriptionParser.TryParseUri(
    "vless://00000000-0000-0000-0000-000000000000@198.51.100.2:443?type=httpupgrade&security=tls&sni=cdn.example.com&host=app.example.com&path=%2Fupgrade&allowInsecure=1&pcs=abcdef&vcn=cdn.example.com#HU-Node");
Assert(huNode != null && huNode.Network == "httpupgrade" && huNode.WsHost == "app.example.com" && huNode.WsPath == "/upgrade" &&
       huNode.AllowInsecure && huNode.PinnedPeerCertSha256 == "abcdef" && huNode.VerifyPeerCertByName == "cdn.example.com",
    "VLESS httpupgrade host, path, pcs, vcn parsed cleanly");

var goodVmessJson = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"v":"2","ps":"VMess-WS","add":"198.51.100.3","port":"443","id":"00000000-0000-0000-0000-000000000000","net":"ws","tls":"tls","sni":"example.com","host":"example.com","path":"/ws"}"""));
var vmNode = SubscriptionParser.TryParseUri($"vmess://{goodVmessJson}");
Assert(vmNode != null && vmNode.Protocol == ProxyProtocol.Vmess && vmNode.Port == 443 && vmNode.Network == "ws",
    "VMess WS+TLS parsed cleanly");

Console.WriteLine("\n=== 3. XrayConfigBuilder Compatibility & Xray 26+ Validation ===");
AssertThrows<InvalidOperationException>(
    () => XrayConfigBuilder.BuildJson(ssPluginNode!, VpnRouteMode.GlobalTrueVpn, 20899),
    "Shadowsocks node with unsupported SIP003 plugin fails explicitly with clear error");

var huJson = XrayConfigBuilder.BuildJson(huNode!, VpnRouteMode.GlobalTrueVpn, 20899, "Ethernet", resolvedServerIp: "198.51.100.42");
using (var doc = JsonDocument.Parse(huJson))
{
    var ob0 = doc.RootElement.GetProperty("outbounds")[0];
    Assert(ob0.GetProperty("settings").GetProperty("address").GetString() == "198.51.100.42",
        "resolvedServerIp pins outbound dial address (prevents CDN DNS drift vs Kill Switch)");
    var ss = ob0.GetProperty("streamSettings");
    Assert(!ss.GetProperty("tlsSettings").TryGetProperty("allowInsecure", out _),
        "allowInsecure=1 node omits deprecated allowInsecure key (Xray 26+ compatible)");
    Assert(ss.GetProperty("tlsSettings").GetProperty("serverName").GetString() == "cdn.example.com",
        "SNI preserved when outbound address is pinned to resolved IP");
    Assert(ss.GetProperty("tlsSettings").GetProperty("pinnedPeerCertSha256").GetString() == "abcdef",
        "pinnedPeerCertSha256 emitted in tlsSettings");
    Assert(ss.GetProperty("tlsSettings").GetProperty("verifyPeerCertByName").GetString() == "cdn.example.com",
        "verifyPeerCertByName emitted in tlsSettings");
    Assert(ss.GetProperty("httpupgradeSettings").GetProperty("path").GetString() == "/upgrade",
        "httpupgradeSettings.path preserved");
    Assert(ss.GetProperty("httpupgradeSettings").GetProperty("host").GetString() == "app.example.com",
        "httpupgradeSettings.host preserved");
}

if (File.Exists(xrayExe))
{
    var testNodes = new[]
    {
        new ServerNode
        {
            Name = "Test-SS2022",
            Protocol = ProxyProtocol.Shadowsocks,
            Host = "198.51.100.1",
            Port = 2053,
            SsMethod = "2022-blake3-aes-256-gcm",
            UuidOrPassword = Convert.ToBase64String(new byte[32])
        },
        new ServerNode
        {
            Name = "Test-VLESS-AllowInsecure",
            Protocol = ProxyProtocol.Vless,
            Host = "198.51.100.2",
            Port = 443,
            UuidOrPassword = Guid.NewGuid().ToString(),
            Network = "httpupgrade",
            Security = "tls",
            Sni = "example.com",
            WsHost = "app.example.com",
            WsPath = "/upgrade",
            AllowInsecure = true
        },
        new ServerNode
        {
            Name = "Test-VLESS-Reality",
            Protocol = ProxyProtocol.Vless,
            Host = "198.51.100.3",
            Port = 443,
            UuidOrPassword = Guid.NewGuid().ToString(),
            Flow = "xtls-rprx-vision",
            Network = "tcp",
            Security = "reality",
            Sni = "www.microsoft.com",
            RealityPublicKey = Convert.ToBase64String(new byte[32]).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        },
        vmNode!
    };

    foreach (var n in testNodes)
    {
        foreach (var mode in new[] { VpnRouteMode.GlobalTrueVpn, VpnRouteMode.BypassIran, VpnRouteMode.StrictAntiLeak })
        {
            var cfg = XrayConfigBuilder.BuildJson(n, mode, 20899);
            var tmp = Path.Combine(Path.GetTempPath(), $"xg_ci_{Guid.NewGuid():N}.json");
            File.WriteAllText(tmp, cfg);
            try
            {
                var psi = new ProcessStartInfo(xrayExe, $"run -test -c \"{tmp}\"")
                {
                    WorkingDirectory = assetDir,
                    UseShellExecute = false,
                    RedirectStandardError = true,
                    RedirectStandardOutput = true,
                    CreateNoWindow = true
                };
                psi.Environment["XRAY_LOCATION_ASSET"] = assetDir;
                using var p = Process.Start(psi)!;
                var err = p.StandardError.ReadToEnd();
                p.WaitForExit(10_000);
                Assert(p.ExitCode == 0, $"xray run -test passed: {n.Name} [{mode}] {(p.ExitCode != 0 ? err : "")}");
            }
            finally
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }
}
else
{
    Console.WriteLine("  [INFO] assets/xray.exe not present (CI runner) — skipped external xray -test");
}

Console.WriteLine("\n=== 4. Watchdog Auto-Reconnect Retry State Machine ===");
{
    var seen = new List<int>();
    bool ok = await TrueVpnEngine.RunReconnectAttemptsAsync(
        attemptAsync: (attempt, _) => { seen.Add(attempt); return Task.FromResult(attempt == 5); },
        maxAttempts: 5,
        backoff: _ => TimeSpan.Zero);
    Assert(ok && seen.SequenceEqual([1, 2, 3, 4, 5]),
        "Watchdog retries all 5 attempts without self-cancelling (succeeded on #5)");

    seen.Clear();
    bool failedAll = await TrueVpnEngine.RunReconnectAttemptsAsync(
        attemptAsync: (attempt, _) => { seen.Add(attempt); return Task.FromResult(false); },
        maxAttempts: 5,
        backoff: _ => TimeSpan.Zero);
    Assert(!failedAll && seen.SequenceEqual([1, 2, 3, 4, 5]),
        "Watchdog runs all 5 attempts and returns false when all fail");

    seen.Clear();
    using var cts = new CancellationTokenSource();
    bool cancelled = await TrueVpnEngine.RunReconnectAttemptsAsync(
        attemptAsync: (attempt, _) => { seen.Add(attempt); if (attempt == 2) cts.Cancel(); return Task.FromResult(false); },
        maxAttempts: 5,
        backoff: _ => TimeSpan.Zero,
        ct: cts.Token);
    Assert(!cancelled && seen.SequenceEqual([1, 2]),
        "Watchdog honors explicit user cancellation immediately");
}

Console.WriteLine("\n=== 5. Kill Switch IPv4 Range Exclusion ===");
{
    var srv1 = IPAddress.Parse("198.51.100.10");
    var srv2 = IPAddress.Parse("198.51.100.12");
    var srv3 = IPAddress.Parse("203.0.113.5");
    var ranges = WindowsNetworkCleaner.BuildPublicRangesExcluding([srv1, srv2, srv3]);
    bool InRanges(string ipStr)
    {
        var b = IPAddress.Parse(ipStr).GetAddressBytes();
        uint v = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        foreach (var r in ranges)
        {
            var parts = r.Split('-');
            var sb = IPAddress.Parse(parts[0]).GetAddressBytes();
            var eb = IPAddress.Parse(parts[1]).GetAddressBytes();
            uint s = ((uint)sb[0] << 24) | ((uint)sb[1] << 16) | ((uint)sb[2] << 8) | sb[3];
            uint e = ((uint)eb[0] << 24) | ((uint)eb[1] << 16) | ((uint)eb[2] << 8) | eb[3];
            if (v >= s && v <= e) return true;
        }
        return false;
    }
    Assert(!InRanges("198.51.100.10") && !InRanges("198.51.100.12") && !InRanges("203.0.113.5"),
        "Kill switch multi-IP range excludes all allowed VPN server & ping endpoints");
    Assert(!InRanges("127.0.0.1") && !InRanges("192.168.1.1") && !InRanges("10.0.0.1"),
        "Kill switch range excludes loopback and RFC1918 LAN");
    Assert(InRanges("198.51.100.9") && InRanges("198.51.100.11") && InRanges("198.51.100.13") && InRanges("1.1.1.1"),
        "Kill switch range blocks neighboring & public IPs outside tunnel");
}

Console.WriteLine("\n=== 6. Diagnostic Report Privacy Redaction ===");
{
    var rep = new DiagnosticReport
    {
        Items =
        [
            new DiagnosticItem
            {
                Id = "exit",
                Title = "Public Exit IP & Country",
                Severity = DiagnosticSeverity.Warn,
                Detail = "Currently disconnected — real IP: 5.200.10.20 (IR). Connect XGate."
            },
            new DiagnosticItem
            {
                Id = "dns",
                Title = "DNS Resolution",
                Severity = DiagnosticSeverity.Fail,
                Detail = "ISP DNS returned 10.10.34.35 instead of 1.1.1.1; IPv6 2001:db8:abcd::42 seen."
            }
        ]
    };
    var txt = rep.ToSupportText("1.6.0", isConnected: false, activeNodeName: "Node-EU-1", exitIp: "5.200.10.20");
    Assert(!txt.Contains("5.200.10.20", StringComparison.Ordinal), "Disconnected report redacts real IPv4");
    Assert(!txt.Contains("2001:db8:abcd::42", StringComparison.Ordinal), "Disconnected report redacts real IPv6");
    Assert(txt.Contains("[redacted while disconnected]", StringComparison.Ordinal), "Exit header marked redacted while disconnected");
    Assert(txt.Contains("10.10.34.35", StringComparison.Ordinal) && txt.Contains("1.1.1.1", StringComparison.Ordinal),
        "Diagnostic sinkhole & public resolver IPs kept readable");
}

Console.WriteLine("\n=== 7. DPAPI Encrypted StateStore & Network Backup Round-Trip ===");
{
    var tmpState = Path.Combine(Path.GetTempPath(), $"xg_state_{Guid.NewGuid():N}.json");
    var tmpBackup = Path.Combine(Path.GetTempPath(), $"xg_bak_{Guid.NewGuid():N}.json");
    try
    {
        var st = new AppState
        {
            SubscriptionUrl = "https://example.com/sub/super-secret-token",
            RouteMode = VpnRouteMode.StrictAntiLeak,
            KillSwitchEnabled = true,
            CustomNodes = [ssNode!]
        };
        StateStore.Save(st, tmpState);
        var rawOnDisk = File.ReadAllText(tmpState);
        Assert(DpapiProtector.IsProtectedPayload(rawOnDisk), "state.json is DPAPI-encrypted on disk");
        Assert(!rawOnDisk.Contains("super-secret-token", StringComparison.Ordinal) && !rawOnDisk.Contains("BBBBBBBB", StringComparison.Ordinal),
            "Subscription URL and Shadowsocks key do NOT appear in plaintext on disk");

        var loaded = StateStore.Load(tmpState);
        Assert(loaded.SubscriptionUrl == st.SubscriptionUrl && loaded.RouteMode == VpnRouteMode.StrictAntiLeak &&
               loaded.CustomNodes.Count == 1 && loaded.CustomNodes[0].UuidOrPassword == ssNode!.UuidOrPassword,
            "DPAPI StateStore round-trip restores full AppState accurately");

        // Legacy plaintext migration readability
        File.WriteAllText(tmpState, """{"SubscriptionUrl":"https://example.com/legacy","RouteMode":1}""");
        var legacy = StateStore.Load(tmpState);
        Assert(legacy.SubscriptionUrl == "https://example.com/legacy" && legacy.RouteMode == VpnRouteMode.BypassIran,
            "Legacy plaintext state.json remains readable");

        // Backup serialization (including binary WinINet/WinHTTP blobs & Teredo/ISATAP/6to4 states)
        var bak = new WindowsNetworkBackup
        {
            CapturedUnix = 123456,
            ProxyModified = true,
            Ipv6BindingAlias = "Ethernet",
            Ipv6WasEnabled = true,
            TeredoOriginalState = "client",
            IsatapOriginalState = "default",
            SixToFourOriginalState = "default"
        };
        bak.HkcuValues[@"Software\Test|ProxyEnable"] = new RegistryValueBackup { Existed = true, Kind = "DWord", DwordValue = 1 };
        bak.HkcuValues[@"Software\Test\Connections|DefaultConnectionSettings"] = new RegistryValueBackup
        {
            Existed = true,
            Kind = "Binary",
            Base64BinaryValue = Convert.ToBase64String([0x46, 0x00, 0x00, 0x00, 0x03])
        };
        bak.HklmValues[@"SOFTWARE\Policies\Google\Chrome|QuicAllowed"] = new RegistryValueBackup { Existed = false };
        WindowsNetworkCleaner.SaveBackup(bak, tmpBackup);
        var bak2 = WindowsNetworkCleaner.LoadOrCreateBackup(tmpBackup);
        Assert(bak2.ProxyModified && bak2.HkcuValues[@"Software\Test|ProxyEnable"].DwordValue == 1 &&
               bak2.HkcuValues[@"Software\Test\Connections|DefaultConnectionSettings"].Base64BinaryValue != null &&
               bak2.TeredoOriginalState == "client" && bak2.IsatapOriginalState == "default" && bak2.SixToFourOriginalState == "default" &&
               !bak2.HklmValues[@"SOFTWARE\Policies\Google\Chrome|QuicAllowed"].Existed,
            "WindowsNetworkBackup preserves exact DWORD, Binary (DefaultConnectionSettings/WinHTTP), Teredo/ISATAP/6to4 & non-existent markers");
    }
    finally
    {
        try { File.Delete(tmpState); } catch { }
        try { File.Delete(tmpBackup); } catch { }
    }
}

Console.WriteLine("\n=== 8. Behavioral Hardening (GeoIP Bounds, Runtime Dir, Orb/Switch State Machine, Corrupt State) ===");
{
    Assert(GeoDataManager.LocalGeoDir.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), StringComparison.OrdinalIgnoreCase),
        $"GeoDataManager.LocalGeoDir resides under ProgramData: {GeoDataManager.LocalGeoDir}");

    // Behavioral check: LatencyTester.ResolveSecureRuntimeDir NEVER returns %TEMP%
    var runtimeDir = LatencyTester.ResolveSecureRuntimeDir();
    var tempFull = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\');
    var runtimeFull = Path.GetFullPath(runtimeDir).TrimEnd('\\');
    Assert(!runtimeFull.StartsWith(tempFull, StringComparison.OrdinalIgnoreCase),
        $"LatencyTester.ResolveSecureRuntimeDir() is outside shared %TEMP%: {runtimeFull}");

    // Behavioral check: Hero Orb action NEVER releases Kill Switch when disconnected!
    Assert(TrueVpnEngine.ResolveOrbAction(isConnected: false, isReconnecting: false, isKillSwitchActive: false) == OrbPrimaryAction.Connect,
        "Orb resolves to Connect when idle and Kill Switch is off");
    Assert(TrueVpnEngine.ResolveOrbAction(isConnected: false, isReconnecting: false, isKillSwitchActive: true) == OrbPrimaryAction.ReconnectUnderKillSwitch,
        "Orb resolves to ReconnectUnderKillSwitch (NEVER Disconnect/Release) when disconnected with Kill Switch armed");
    Assert(TrueVpnEngine.ResolveOrbAction(isConnected: true, isReconnecting: false, isKillSwitchActive: true) == OrbPrimaryAction.Disconnect,
        "Orb resolves to Disconnect when actively connected");
    Assert(TrueVpnEngine.ResolveOrbAction(isConnected: false, isReconnecting: true, isKillSwitchActive: true) == OrbPrimaryAction.Disconnect,
        "Orb resolves to Disconnect while reconnecting");

    // Behavioral check: Failed server switch keeps ConnectionLost state when Kill Switch stays armed
    var (lockedFailState, lockedFailNote) = TrueVpnEngine.EvaluateConnectFailureState(keepKillSwitchLocked: true);
    Assert(lockedFailState == EngineState.ConnectionLost && lockedFailNote.Contains("Kill Switch", StringComparison.OrdinalIgnoreCase),
        "Failed switch under Kill Switch reports EngineState.ConnectionLost (never falsely Disconnected)");
    var (unlockedFailState, _) = TrueVpnEngine.EvaluateConnectFailureState(keepKillSwitchLocked: false);
    Assert(unlockedFailState == EngineState.Disconnected,
        "Failed connect without Kill Switch reports EngineState.Disconnected");

    // Behavioral check: Plaintext link detection across all 4 protocols
    Assert(TrueVpnEngine.IsUnencryptedNode(new ServerNode { Protocol = ProxyProtocol.Vless, Security = "none", Encryption = "none" }),
        "Plaintext VLESS (security=none) flagged as unencrypted");
    Assert(!TrueVpnEngine.IsUnencryptedNode(new ServerNode { Protocol = ProxyProtocol.Vless, Security = "reality", Encryption = "none" }),
        "VLESS Reality recognized as encrypted");
    Assert(!TrueVpnEngine.IsUnencryptedNode(new ServerNode { Protocol = ProxyProtocol.Vless, Security = "tls", Encryption = "none" }),
        "VLESS TLS recognized as encrypted");
    Assert(TrueVpnEngine.IsUnencryptedNode(new ServerNode { Protocol = ProxyProtocol.Trojan, Security = "none" }),
        "Plaintext Trojan (security=none) flagged as unencrypted");
    Assert(TrueVpnEngine.IsUnencryptedNode(new ServerNode { Protocol = ProxyProtocol.Vmess, Security = "none", Encryption = "none" }),
        "Plaintext VMess (security=none, encryption=none) flagged as unencrypted");
    Assert(!TrueVpnEngine.IsUnencryptedNode(new ServerNode { Protocol = ProxyProtocol.Shadowsocks, SsMethod = "2022-blake3-aes-128-gcm" }),
        "Shadowsocks-2022 recognized as encrypted");

    // Behavioral check: WFP-valid NonTunLocalIpv4Expr covers all physical NIC unicast IPs & excludes 0.0.0.0, 127/8, 198.18.0.1, 255.255.255.255
    var localRanges = WindowsNetworkCleaner.NonTunLocalIpv4Expr.Replace("'", "").Split(',');
    bool InLocalRanges(string ipStr)
    {
        var b = IPAddress.Parse(ipStr).GetAddressBytes();
        uint v = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        foreach (var r in localRanges)
        {
            var parts = r.Split('-');
            var sb = IPAddress.Parse(parts[0]).GetAddressBytes();
            var eb = IPAddress.Parse(parts[1]).GetAddressBytes();
            uint s = ((uint)sb[0] << 24) | ((uint)sb[1] << 16) | ((uint)sb[2] << 8) | sb[3];
            uint e = ((uint)eb[0] << 24) | ((uint)eb[1] << 16) | ((uint)eb[2] << 8) | eb[3];
            if (v >= s && v <= e) return true;
        }
        return false;
    }
    Assert(!InLocalRanges("0.0.0.0") && !InLocalRanges("127.0.0.1") && !InLocalRanges("198.18.0.1") && !InLocalRanges("255.255.255.255"),
        "NonTunLocalIpv4Expr excludes unspecified 0.0.0.0, loopback 127.0.0.1, Wintun 198.18.0.1 & broadcast");
    Assert(InLocalRanges("10.0.0.5") && InLocalRanges("100.64.1.2") && InLocalRanges("172.16.0.9") &&
           InLocalRanges("192.168.1.50") && InLocalRanges("198.18.0.0") && InLocalRanges("198.18.0.2") && InLocalRanges("203.0.113.5"),
        "NonTunLocalIpv4Expr covers RFC1918, CGNAT, and all physical unicast IPv4 host addresses");

    // Performance constants & configurable QUIC toggle check
    Assert(TrueVpnEngine.TunMtu == 1360 && TrueVpnEngine.TunTcpBufferSize == "2MB",
        $"Optimized Wintun performance parameters active (MTU={TrueVpnEngine.TunMtu}, TCP buffers={TrueVpnEngine.TunTcpBufferSize})");

    var quicOffJson = XrayConfigBuilder.BuildJson(ssNode!, VpnRouteMode.GlobalTrueVpn, 20899, blockQuic: false);
    Assert(!quicOffJson.Contains("\"port\": 443", StringComparison.Ordinal),
        "XrayConfigBuilder allows UDP:443 QUIC/HTTP3 when blockQuic=false in Global mode");
    var strictQuicJson = XrayConfigBuilder.BuildJson(ssNode!, VpnRouteMode.StrictAntiLeak, 20899, blockQuic: false);
    Assert(strictQuicJson.Contains("\"port\": 443", StringComparison.Ordinal),
        "XrayConfigBuilder ALWAYS blocks UDP:443 QUIC in StrictAntiLeak mode even if blockQuic=false");

    // Behavioral check: Fail-closed protection preconditions MUST throw on any armed=false required protection!
    AssertThrows<InvalidOperationException>(
        () => TrueVpnEngine.EnforceProtectionPreconditions(ipv6LeakBlockArmed: false, killSwitchRequired: false, killSwitchArmed: false, strictRequired: false, strictArmed: false),
        "Fail-closed: failed IPv6 leak block aborts connection");
    AssertThrows<InvalidOperationException>(
        () => TrueVpnEngine.EnforceProtectionPreconditions(ipv6LeakBlockArmed: true, killSwitchRequired: true, killSwitchArmed: false, strictRequired: false, strictArmed: false),
        "Fail-closed: failed native WFP Kill Switch aborts connection when Kill Switch is required");
    AssertThrows<InvalidOperationException>(
        () => TrueVpnEngine.EnforceProtectionPreconditions(ipv6LeakBlockArmed: true, killSwitchRequired: true, killSwitchArmed: true, strictRequired: true, strictArmed: false),
        "Fail-closed: failed Strict firewall rules abort connection in Strict mode");
    TrueVpnEngine.EnforceProtectionPreconditions(ipv6LeakBlockArmed: true, killSwitchRequired: true, killSwitchArmed: true, strictRequired: true, strictArmed: true);
    Assert(true, "Fail-closed: all preconditions armed allows protected connection");
    TrueVpnEngine.EnforceProtectionPreconditions(ipv6LeakBlockArmed: true, killSwitchRequired: false, killSwitchArmed: false, strictRequired: false, strictArmed: false);
    Assert(true, "Fail-closed: allows connection when optional Kill Switch is disabled and IPv6 block is armed");

    // Behavioral check: Disconnect outcome propagation (never falsely claims Disconnected on WFP removal failure!)
    var (dState1, dKs1, dWarn1) = TrueVpnEngine.EvaluateDisconnectOutcome(true, false, true, true);
    Assert(dState1 == EngineState.ConnectionLost && dKs1 && !string.IsNullOrWhiteSpace(dWarn1),
        "Failed WFP Kill Switch removal preserves ConnectionLost + KillSwitchStillActive + explicit warning");
    var (dState2, dKs2, dWarn2) = TrueVpnEngine.EvaluateDisconnectOutcome(true, true, true, false);
    Assert(dState2 == EngineState.Disconnected && !dKs2 && !string.IsNullOrWhiteSpace(dWarn2),
        "Partial Windows backup restore surfaces explicit warning while reporting tunnel closed");
    var (dState3, dKs3, dWarn3) = TrueVpnEngine.EvaluateDisconnectOutcome(true, true, true, true);
    Assert(dState3 == EngineState.Disconnected && !dKs3 && dWarn3 == null,
        "Verified WFP removal + verified backup restore yields clean Disconnected state");

    // Behavioral check: Expected WFP filter-key sets & 4-state Partial/Protected/Inactive classification
    var full13 = WfpKillSwitch.GetExpectedFilterKeys(allowUdpToServer: true);
    var tcp12 = WfpKillSwitch.GetExpectedFilterKeys(allowUdpToServer: false);
    Assert(full13.Count == 13 && tcp12.Count == 12,
        "WfpKillSwitch defines exact 13-key (TCP+UDP) and 12-key (TCP-only) filter sets");
    Assert(WfpKillSwitch.ClassifyFilterKeys(new HashSet<Guid>()) == WfpLockStatus.Inactive,
        "ClassifyFilterKeys classifies empty set as Inactive");
    Assert(WfpKillSwitch.ClassifyFilterKeys(full13) == WfpLockStatus.Protected &&
           WfpKillSwitch.ClassifyFilterKeys(tcp12) == WfpLockStatus.Protected,
        "ClassifyFilterKeys classifies complete 13-key and 12-key sets as Protected");

    // Partial policy (e.g. only 1 permit filter left, or missing IPv6/IPv4 catch-all block) MUST be Partial, NEVER Protected!
    var onlyOnePermit = new HashSet<Guid> { full13.First() };
    Assert(WfpKillSwitch.ClassifyFilterKeys(onlyOnePermit) == WfpLockStatus.Partial,
        "ClassifyFilterKeys classifies single leftover permit filter as Partial (NEVER Protected)");
    var missingV6Block = new HashSet<Guid>(full13);
    missingV6Block.Remove(new Guid("7E4A1C2B-9D8E-4F3A-B6C5-10293847570D"));
    Assert(WfpKillSwitch.ClassifyFilterKeys(missingV6Block) == WfpLockStatus.Partial,
        "ClassifyFilterKeys classifies policy missing IPv6 catch-all block as Partial (NEVER Protected)");
    var missingV4Block = new HashSet<Guid>(full13);
    missingV4Block.Remove(new Guid("7E4A1C2B-9D8E-4F3A-B6C5-10293847570C"));
    Assert(WfpKillSwitch.ClassifyFilterKeys(missingV4Block) == WfpLockStatus.Partial,
        "ClassifyFilterKeys classifies policy missing IPv4 catch-all block as Partial (NEVER Protected)");

    // Behavioral check: Non-admin WFP query returns Unknown (NEVER falsely Inactive!)
    if (!WindowsNetworkCleaner.IsAdministrator())
    {
        var nonAdmStatus = WfpKillSwitch.QueryStatus();
        Assert(nonAdmStatus.Status == WfpLockStatus.Unknown,
            "WfpKillSwitch.QueryStatus returns Unknown (never Inactive) when BFE cannot be queried");
    }

    // Behavioral check: Exact RegistryValueKind preservation in backup serialization (ExpandString, MultiString, QWord)
    var tmpKindBak = Path.Combine(Path.GetTempPath(), $"xg_kind_bak_{Guid.NewGuid():N}.json");
    try
    {
        var kb = new WindowsNetworkBackup();
        kb.HkcuValues[@"Software\Test|Exp"] = new RegistryValueBackup { Existed = true, Kind = "ExpandString", StringValue = "%USERPROFILE%\\pac" };
        kb.HkcuValues[@"Software\Test|Multi"] = new RegistryValueBackup { Existed = true, Kind = "MultiString", MultiStringValue = ["a", "b"] };
        kb.HkcuValues[@"Software\Test|Q"] = new RegistryValueBackup { Existed = true, Kind = "QWord", QwordValue = 9_000_000_000L };
        WindowsNetworkCleaner.SaveBackup(kb, tmpKindBak);
        var kb2 = WindowsNetworkCleaner.LoadOrCreateBackup(tmpKindBak);
        Assert(kb2.HkcuValues[@"Software\Test|Exp"].Kind == "ExpandString" &&
               kb2.HkcuValues[@"Software\Test|Multi"].MultiStringValue?.SequenceEqual(["a", "b"]) == true &&
               kb2.HkcuValues[@"Software\Test|Q"].QwordValue == 9_000_000_000L,
            "WindowsNetworkBackup preserves ExpandString, MultiString, and QWord registry types");
    }
    finally
    {
        try { File.Delete(tmpKindBak); } catch { }
    }

    // Behavioral check: Subscription redirect downgrade rejection & node count cap
    AssertThrows<InvalidOperationException>(
        () => SubscriptionParser.ValidateRedirectTarget(new Uri("https://example.com/sub"), new Uri("http://example.com/sub"), allowInsecureHttp: false),
        "SubscriptionParser blocks HTTPS -> HTTP redirect downgrade");
    SubscriptionParser.ValidateRedirectTarget(new Uri("https://example.com/a"), new Uri("https://cdn.example.com/b"), allowInsecureHttp: false);
    Assert(true, "SubscriptionParser permits HTTPS -> HTTPS redirect");

    var manyLines = string.Join("\n", Enumerable.Range(1, SubscriptionParser.MaxNodeCount + 150)
        .Select(i => $"vless://00000000-0000-0000-0000-000000000000@198.51.100.1:{(i % 60000) + 1000}?security=tls#N{i}"));
    var capped = SubscriptionParser.ParseSubscriptionText(manyLines);
    Assert(capped.Count == SubscriptionParser.MaxNodeCount,
        $"SubscriptionParser enforces MaxNodeCount cap ({SubscriptionParser.MaxNodeCount})");

    // Build minimal protobuf geoip.dat payloads to test IranRouteManager CIDR hijack defense
    static byte[] EncodeVarint(ulong v)
    {
        var list = new List<byte>();
        do
        {
            byte b = (byte)(v & 0x7F);
            v >>= 7;
            if (v != 0) b |= 0x80;
            list.Add(b);
        } while (v != 0);
        return [.. list];
    }

    static byte[] EncodeLengthDelim(int fieldNum, byte[] payload)
    {
        var tag = EncodeVarint((ulong)((fieldNum << 3) | 2));
        var len = EncodeVarint((ulong)payload.Length);
        return [.. tag, .. len, .. payload];
    }

    static byte[] BuildFakeGeoIp(string countryCode, (byte[] Ip, uint Prefix)[] cidrs)
    {
        var entry = new List<byte>();
        entry.AddRange(EncodeLengthDelim(1, Encoding.UTF8.GetBytes(countryCode)));
        foreach (var (ip, pfx) in cidrs)
        {
            var cidrBytes = new List<byte>();
            cidrBytes.AddRange(EncodeLengthDelim(1, ip));
            cidrBytes.AddRange(EncodeVarint(2 << 3));
            cidrBytes.AddRange(EncodeVarint(pfx));
            entry.AddRange(EncodeLengthDelim(2, [.. cidrBytes]));
        }
        return EncodeLengthDelim(1, [.. entry]);
    }

    var tmpGeo = Path.Combine(Path.GetTempPath(), $"xg_geo_test_{Guid.NewGuid():N}.dat");
    try
    {
        // Forged 0.0.0.0/1 + 128.0.0.0/1 hijack (full IPv4 bypass attempt) MUST throw InvalidDataException
        File.WriteAllBytes(tmpGeo, BuildFakeGeoIp("ir", [([0, 0, 0, 0], 1), ([128, 0, 0, 0], 1)]));
        AssertThrows<InvalidDataException>(
            () => IranRouteManager.LoadIranIpv4Cidrs(tmpGeo),
            "IranRouteManager rejects forged 0.0.0.0/1 mega-route hijack in geoip.dat");

        // Forged /8 prefix (below MinAllowedIpv4Prefix=10) MUST throw InvalidDataException
        File.WriteAllBytes(tmpGeo, BuildFakeGeoIp("ir", [([1, 0, 0, 0], 8)]));
        AssertThrows<InvalidDataException>(
            () => IranRouteManager.LoadIranIpv4Cidrs(tmpGeo),
            "IranRouteManager rejects disallowed /8 IPv4 prefix in geoip.dat");

        // Forged ten /10 blocks = 41.9M IPs (> 35M cap) MUST throw InvalidDataException
        var tenSlash10 = Enumerable.Range(10, 10).Select(o => (new byte[] { (byte)o, 0, 0, 0 }, 10u)).ToArray();
        File.WriteAllBytes(tmpGeo, BuildFakeGeoIp("ir", tenSlash10));
        AssertThrows<InvalidDataException>(
            () => IranRouteManager.LoadIranIpv4Cidrs(tmpGeo),
            "IranRouteManager rejects forged geoip.dat exceeding 35M total IPv4 address cap");

        // Legitimate small IR allocation passes cleanly
        File.WriteAllBytes(tmpGeo, BuildFakeGeoIp("ir", [([5, 200, 0, 0], 16), ([2, 176, 0, 0], 14)]));
        var okCidrs = IranRouteManager.LoadIranIpv4Cidrs(tmpGeo);
        Assert(okCidrs.Count == 2, "IranRouteManager accepts legitimate IR CIDRs");

        // If bundled assets/geoip.dat exists locally, verify it passes all bounds cleanly!
        var realGeo = Path.Combine(assetDir, "geoip.dat");
        if (File.Exists(realGeo))
        {
            var realCidrs = IranRouteManager.LoadIranIpv4Cidrs(realGeo);
            Assert(realCidrs.Count is > 100 and <= IranRouteManager.MaxAllowedCollapsedCidrs,
                $"Bundled real geoip.dat passed CIDR bounds cleanly ({realCidrs.Count} collapsed IR routes)");
        }
    }
    finally
    {
        try { File.Delete(tmpGeo); } catch { }
    }

    // Corrupt state.json backup preservation test
    var tmpCorruptDir = Path.Combine(Path.GetTempPath(), $"xg_corrupt_{Guid.NewGuid():N}");
    Directory.CreateDirectory(tmpCorruptDir);
    try
    {
        var corruptState = Path.Combine(tmpCorruptDir, "state.json");
        File.WriteAllText(corruptState, "DPAPI_V1:NOT_VALID_BASE64_OR_CIPHERTEXT!!!");
        var recovered = StateStore.Load(corruptState);
        var backups = Directory.GetFiles(tmpCorruptDir, "state.json.corrupt.*.bak");
        Assert(recovered != null && backups.Length == 1 && !string.IsNullOrWhiteSpace(StateStore.LastLoadWarning),
            "Corrupted state.json is backed up as .corrupt.*.bak with warning instead of silently wiped");
    }
    finally
    {
        try { Directory.Delete(tmpCorruptDir, recursive: true); } catch { }
    }

    // CDN ws / httpupgrade Host header fallback when outbound is pinned to resolvedServerIp
    var wsNoHost = new ServerNode
    {
        Name = "CDN-WS-NoHost",
        Protocol = ProxyProtocol.Vless,
        Host = "cdn.example.com",
        Port = 80,
#pragma warning disable S2068 // Dummy RFC test UUID, not a credential
        UuidOrPassword = "11111111-1111-1111-1111-111111111111",
#pragma warning restore S2068
        Network = "ws",
        Security = "none",
        WsPath = "/ws",
        WsHost = ""
    };
    var wsCdnJson = System.Text.Json.Nodes.JsonNode.Parse(XrayConfigBuilder.BuildJson(wsNoHost, VpnRouteMode.GlobalTrueVpn, 20808, resolvedServerIp: "198.51.100.42"))!;
    var wsHostHeader = wsCdnJson["outbounds"]![0]!["streamSettings"]!["wsSettings"]!["host"]?.GetValue<string>();
    Assert(wsHostHeader == "cdn.example.com",
        "XrayConfigBuilder preserves domain Host header for ws without TLS/host= when dial IP is pinned");

    var huNoHost = new ServerNode
    {
        Name = "CDN-HU-NoHost",
        Protocol = ProxyProtocol.Vless,
        Host = "edge.example.org",
        Port = 80,
#pragma warning disable S2068 // Dummy RFC test UUID, not a credential
        UuidOrPassword = "11111111-1111-1111-1111-111111111111",
#pragma warning restore S2068
        Network = "httpupgrade",
        Security = "none",
        WsPath = "/up",
        WsHost = ""
    };
    var huCdnJson = System.Text.Json.Nodes.JsonNode.Parse(XrayConfigBuilder.BuildJson(huNoHost, VpnRouteMode.GlobalTrueVpn, 20808, resolvedServerIp: "198.51.100.43"))!;
    var huHostHeader = huCdnJson["outbounds"]![0]!["streamSettings"]!["httpupgradeSettings"]?["host"]?.GetValue<string>();
    Assert(huHostHeader == "edge.example.org",
        "XrayConfigBuilder preserves domain host for httpupgrade without TLS/host= when dial IP is pinned");

    // Turbo Fast Mode opt-in & Strict override tests
    Assert(new AppState().TurboFastMode == false,
        "AppState.TurboFastMode defaults to false (safe fail-closed by default)");
    var turboProf = TrueVpnEngine.ResolveSessionProfile(turboFastMode: true, VpnRouteMode.GlobalTrueVpn, blockQuic: true);
    Assert(turboProf.Mtu == TrueVpnEngine.TurboTunMtu && turboProf.TcpBufferSize == "4MB" && !turboProf.BlockQuic &&
           !turboProf.EnforceFirewallAndKillSwitch && !turboProf.EnforceCleanNetwork && !turboProf.BlockingExitProbe,
        "Turbo Fast Mode selects MTU 1420, 4MB buffers, QUIC ON, and skips Kill Switch/firewall/cleanup/blocking probe");
    var strictOverrideProf = TrueVpnEngine.ResolveSessionProfile(turboFastMode: true, VpnRouteMode.StrictAntiLeak, blockQuic: false);
    Assert(strictOverrideProf.EnforceFirewallAndKillSwitch && strictOverrideProf.BlockQuic && strictOverrideProf.Mtu == TrueVpnEngine.TunMtu,
        "StrictAntiLeak mode always overrides TurboFastMode and enforces fail-closed protection + QUIC block");
}

Console.WriteLine("\n=== 9. Offline ECDSA P-256 Update Signature Verification ===");
{
    // Verify hardcoded pinned release public key is a valid NIST P-256 key
    using (var pinned = ECDsa.Create())
    {
        pinned.ImportFromPem(UpdateChecker.PinnedReleasePublicKeyPem);
        Assert(pinned.KeySize == 256, "UpdateChecker.PinnedReleasePublicKeyPem loads as valid ECDSA P-256 key");
    }

    // Generate ephemeral keypair to test canonical signing & tamper rejection
    using var testKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var testPubPem = testKey.ExportSubjectPublicKeyInfoPem();
    const string fakeSha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    var canonicalPatch = UpdateChecker.BuildCanonicalPayload("patch", "1.6.3", fakeSha, 2_000_000);
    var sigB64 = Convert.ToBase64String(
        testKey.SignData(Encoding.UTF8.GetBytes(canonicalPatch), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

    Assert(UpdateChecker.VerifyArtifactSignature("patch", "1.6.3", fakeSha, 2_000_000, sigB64, testPubPem),
        "Valid ECDSA P-256 DER signature verifies cleanly");
    Assert(!UpdateChecker.VerifyArtifactSignature("patch", "1.6.3", "b" + fakeSha[1..], 2_000_000, sigB64, testPubPem),
        "Tampered SHA-256 checksum rejected by signature verification");
    Assert(!UpdateChecker.VerifyArtifactSignature("patch", "1.6.4", fakeSha, 2_000_000, sigB64, testPubPem),
        "Tampered version rejected by signature verification");
    Assert(!UpdateChecker.VerifyArtifactSignature("patch", "1.6.3", fakeSha, 2_000_001, sigB64, testPubPem),
        "Tampered byte size rejected by signature verification");
    Assert(!UpdateChecker.VerifyArtifactSignature("setup", "1.6.3", fakeSha, 2_000_000, sigB64, testPubPem),
        "Cross-artifact kind replay (patch sig as setup) rejected");
    Assert(!UpdateChecker.VerifyArtifactSignature("patch", "1.6.3", fakeSha, 2_000_000, "", testPubPem),
        "Missing/empty signature rejected");
    Assert(!UpdateChecker.VerifyArtifactSignature("patch", "1.6.3", fakeSha, 2_000_000, sigB64),
        "Signature signed by unauthorized key is rejected by pinned release public key");
}

Console.WriteLine("\n=== 9b. Auto-Tune Profile & Tun Bounds ===");
{
    Assert(TrueVpnEngine.SanitizeMtu(1400, 1360) == 1400, "SanitizeMtu accepts valid 1400");
    Assert(TrueVpnEngine.SanitizeMtu(500, 1360) == 1360, "SanitizeMtu rejects below-min 500");
    Assert(TrueVpnEngine.SanitizeMtu(9000, 1360) == 1360, "SanitizeMtu rejects jumbo 9000");
    Assert(TrueVpnEngine.SanitizeTcpBuffer("4MB", "2MB") == "4MB", "SanitizeTcpBuffer accepts 4MB");
    Assert(TrueVpnEngine.SanitizeTcpBuffer("999MB", "2MB") == "2MB", "SanitizeTcpBuffer rejects invalid buffer");
    var tunedProf = TrueVpnEngine.ResolveSessionProfile(false, VpnRouteMode.GlobalTrueVpn, true, 1280, "1MB");
    Assert(tunedProf.Mtu == 1280 && tunedProf.TcpBufferSize == "1MB" && tunedProf.EnforceFirewallAndKillSwitch,
        "ResolveSessionProfile honors custom safe MTU/buffer while keeping protection ON");
    var (safeMtu, safeBuf, safeBlockQ, safeKs) = ConnectionTuner.RecommendProfile(1500, 180, 0, unsafeTurboMode: false);
    Assert(safeMtu == 1420 && safeBuf == "4MB" && safeBlockQ && safeKs,
        "ConnectionTuner safe mode picks 1420/4MB/KillSwitch=ON on clean high-RTT path");
    var (lossyMtu, lossyBuf, _, lossyKs) = ConnectionTuner.RecommendProfile(1460, 220, 40, unsafeTurboMode: false);
    Assert(lossyMtu == 1280 && lossyBuf == "1MB" && lossyKs,
        "ConnectionTuner safe mode tightens to 1280/1MB on high packet loss");
    var (turboMtu, turboBuf, turboBlockQ, turboKs) = ConnectionTuner.RecommendProfile(1500, 80, 0, unsafeTurboMode: true);
    Assert(turboMtu == 1420 && turboBuf == "4MB" && !turboBlockQ && !turboKs,
        "ConnectionTuner turbo mode enables 1420/4MB/QUIC ON/KillSwitch=OFF");
    Assert(UpdateChecker.IsNewer("1.7.0.1", "1.7.0"),
        "UpdateChecker recognizes 4-part hotfix 1.7.0.1 as newer than 1.7.0");
    Assert(!UpdateChecker.IsNewer("1.7.0", "1.7.0.1"),
        "UpdateChecker rejects downgrade from 1.7.0.1 to 1.7.0");
    Assert(WindowsNetworkCleaner.FirewallTokenListsEqual("5355, 53, 5353", "53,5353,5355"),
        "FirewallTokenListsEqual matches port lists regardless of order or whitespace");
    Assert(!WindowsNetworkCleaner.FirewallTokenListsEqual("53,5353", "53,5353,5355"),
        "FirewallTokenListsEqual rejects missing port entries");
    Assert(ConnectionTuner.IsUsableProbeIpv4(IPAddress.Parse("1.1.1.1")),
        "IsUsableProbeIpv4 accepts valid unicast IPv4");
    Assert(!ConnectionTuner.IsUsableProbeIpv4(IPAddress.Parse("127.0.0.1")),
        "IsUsableProbeIpv4 rejects loopback IPv4");
    Assert(!ConnectionTuner.IsUsableProbeIpv4(IPAddress.Parse("224.0.0.1")),
        "IsUsableProbeIpv4 rejects multicast IPv4");
    Assert(!ConnectionTuner.IsUsableProbeIpv4(IPAddress.Parse("0.0.0.0")),
        "IsUsableProbeIpv4 rejects unspecified IPv4");
    var sampleTune = new AutoTuneResult(false, 1280, 1280, "2MB", true, true, 0, 0, 100, "1.1.1.1", null, MtuProbeInconclusive: true);
    Assert(sampleTune.MtuProbeInconclusive,
        "AutoTuneResult distinguishes inconclusive MTU fallback from measured 1280");
}

Console.WriteLine("\n=== 10. Live Windows Filtering Platform (Native BFE + Firewall) Integration Tests (Runs When Elevated / CI) ===");
{
    // Always verify exact 64-bit Windows SDK 26100 WFP struct sizes & field offsets (even non-admin!)
    if (Environment.Is64BitProcess)
    {
        var (filterSize, subLayerOff, filterIdOff, condSize) = WfpKillSwitch.GetNativeStructLayoutMetrics();
        Assert(filterSize == 200 && subLayerOff == 80 && filterIdOff == 176 && condSize == 40,
            $"x64 WFP struct layout exact match (FWPM_FILTER0={filterSize}B, subLayerKey@{subLayerOff}, filterId@{filterIdOff}, cond={condSize}B)");
    }
}
if (WindowsNetworkCleaner.IsAdministrator())
{
    var ipA = IPAddress.Parse("198.51.100.10");
    var ipC = IPAddress.Parse("198.51.100.99");
    var probeAppExe = File.Exists(xrayExe) ? xrayExe : SystemTools.PowerShellExe;

    // Phase A: Live Native WFP BFE lifecycle + REAL KERNEL PACKET-BLOCK PROOF + LIVE DoH Bootstrap Resolution!
    static string RunNetshWfp(string args)
    {
        var netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        var psi = new System.Diagnostics.ProcessStartInfo(netsh, args)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var proc = System.Diagnostics.Process.Start(psi)!;
        var stdout = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit(10000);
        return stdout;
    }

    _ = RunNetshWfp("wfp set options netevents=ON");
    try
    {
        Assert(WfpKillSwitch.Enable(probeAppExe, ipA, 2053, allowUdpToServer: true, log: Console.WriteLine),
            "LIVE NATIVE WFP: WfpKillSwitch.Enable armed & verified exact 13/13 BFE filter keys");
        var q1 = WfpKillSwitch.QueryStatus();
        Assert(q1.Status == WfpLockStatus.Protected && WfpKillSwitch.GetExpectedFilterKeys(true).SetEquals(q1.ActiveFilterKeys),
            "LIVE NATIVE WFP: QueryStatus returned Protected with exact 13/13 filter keys");

        // KERNEL PACKET-BLOCK PROOF 1: Unauthorized outbound TCP:443 to 1.1.1.1 MUST be blocked by BFE (WSAEACCES)!
        bool tcpBlockedByBfe = false;
        try
        {
            using var cli = new TcpClient();
            cli.Connect(IPAddress.Parse("1.1.1.1"), 443);
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.AccessDenied)
        {
            tcpBlockedByBfe = true;
        }
        Assert(tcpBlockedByBfe,
            "LIVE KERNEL BLOCK PROOF: Outbound TCP:443 from unauthorized app blocked by BFE (WSAEACCES 10013)");

        // KERNEL PACKET-BLOCK PROOF 2: External UDP:67 DHCP-rule abuse MUST be dropped by BFE!
        // Note: Windows tcpip.sys evaluates UDP at ALE_AUTH_CONNECT_V4 and either returns WSAEACCES OR silently
        // drops the datagram while logging FWPM_NET_EVENT_TYPE_CLASSIFY_DROP in BFE NetEvents.
        static (bool Dropped, string Summary) ParseBfeClassifyDrop(string xml)
        {
            if (string.IsNullOrWhiteSpace(xml)) return (false, "empty");
            try
            {
                var doc = System.Xml.Linq.XDocument.Parse(xml.Trim());
                var dropEl = doc.Descendants().FirstOrDefault(e =>
                    e.Name.LocalName.Equals("classifyDrop", StringComparison.OrdinalIgnoreCase));
                var typeEl = doc.Descendants().FirstOrDefault(e =>
                    e.Name.LocalName.Equals("type", StringComparison.OrdinalIgnoreCase));
                bool isDrop = dropEl != null
                    || (typeEl?.Value.Contains("CLASSIFY_DROP", StringComparison.OrdinalIgnoreCase) == true);
                var fid = dropEl?.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("filterId", StringComparison.OrdinalIgnoreCase))?.Value ?? "?";
                var lid = dropEl?.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("layerId", StringComparison.OrdinalIgnoreCase))?.Value ?? "?";
                return (isDrop, $"type={typeEl?.Value ?? "?"}, filterId={fid}, layerId={lid}");
            }
            catch (Exception ex)
            {
                return (false, $"xml-parse-error={ex.Message}; raw={(xml.Length > 600 ? xml[..600] : xml).Replace('\n', ' ').Replace('\r', ' ')}");
            }
        }

        bool udp67BlockedByBfe = false;
        string udp67Diag = "WSAEACCES 10013";
        try
        {
            using var udp = new UdpClient();
            udp.Connect(IPAddress.Parse("1.1.1.1"), 67);
            udp.Send([0x01, 0x02, 0x03, 0x04], 4);
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.AccessDenied)
        {
            udp67BlockedByBfe = true;
        }
        if (!udp67BlockedByBfe)
        {
            await Task.Delay(250);
            var evXml = RunNetshWfp("wfp show netevents file=- protocol=17 remoteaddr=1.1.1.1 remoteport=67");
            (udp67BlockedByBfe, udp67Diag) = ParseBfeClassifyDrop(evXml);
            if (!udp67BlockedByBfe)
                udp67Diag += " | xml=" + evXml.Replace('\n', ' ').Replace('\r', ' ');
        }
        Assert(udp67BlockedByBfe,
            $"LIVE KERNEL BLOCK PROOF: External UDP:67 (DHCP abuse attempt) dropped by BFE ({udp67Diag})");

        // KERNEL PACKET-BLOCK PROOF 3: Direct plaintext UDP:53 DNS query to 1.1.1.1 MUST fail & be dropped by BFE!
        bool udp53BlockedByBfe = false;
        string udp53Diag = "no-exception";
        try
        {
            using var dnsUdp = new UdpClient();
            dnsUdp.Client.ReceiveTimeout = 1000;
            dnsUdp.Connect(IPAddress.Parse("1.1.1.1"), 53);
            // Minimal valid DNS A-record query for example.com
            byte[] dnsQuery =
            [
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x07, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e',
                0x03, (byte)'c', (byte)'o', (byte)'m', 0x00, 0x00, 0x01, 0x00, 0x01
            ];
            dnsUdp.Send(dnsQuery, dnsQuery.Length);
            IPEndPoint? ep = null;
            _ = dnsUdp.Receive(ref ep); // Must NEVER receive a reply while Kill Switch is armed!
        }
        catch (SocketException sex) when (sex.SocketErrorCode is SocketError.AccessDenied or SocketError.TimedOut)
        {
            if (sex.SocketErrorCode == SocketError.AccessDenied)
            {
                udp53BlockedByBfe = true;
                udp53Diag = "WSAEACCES 10013";
            }
            else
            {
                await Task.Delay(200);
                var evDns = RunNetshWfp("wfp show netevents file=- protocol=17 remoteaddr=1.1.1.1 remoteport=53");
                (udp53BlockedByBfe, udp53Diag) = ParseBfeClassifyDrop(evDns);
            }
        }
        Assert(udp53BlockedByBfe,
            $"LIVE KERNEL BLOCK PROOF: Direct UDP:53 plaintext DNS leak dropped by BFE ({udp53Diag})");

        // LIVE DoH BOOTSTRAP UNDER LOCKED KILL SWITCH: Test BOTH Cloudflare (/dns-query) AND Google (/resolve)!
        var selfExe = Environment.ProcessPath!;
        Assert(WfpKillSwitch.EnableBootstrapDoH(selfExe, Console.WriteLine),
            "LIVE NATIVE WFP: EnableBootstrapDoH added self-only 1.1.1.1/8.8.8.8:443 permits");
        Assert(WfpKillSwitch.QueryStatus().ActiveFilterKeys.Count == 15,
            "LIVE NATIVE WFP: BFE confirmed 15 active filters (13 KS + 2 DoH bootstrap)");

        var cfIps = await TrueVpnEngine.ResolveIpv4ViaBootstrapDoHAsync(
            "example.com", ["https://1.1.1.1/dns-query?name=example.com&type=A"]);
        Assert(cfIps.Count > 0,
            $"LIVE DoH UNDER KILL SWITCH: Cloudflare /dns-query resolved example.com -> {cfIps[0]}");

        var googleIps = await TrueVpnEngine.ResolveIpv4ViaBootstrapDoHAsync(
            "example.com", ["https://8.8.8.8/resolve?name=example.com&type=A"]);
        Assert(googleIps.Count > 0,
            $"LIVE DoH UNDER KILL SWITCH: Google /resolve JSON fallback resolved example.com -> {googleIps[0]}");

        Assert(WfpKillSwitch.RemoveBootstrapDoH(Console.WriteLine),
            "LIVE NATIVE WFP: RemoveBootstrapDoH returned verified true");
        var qPostDoh = WfpKillSwitch.QueryStatus();
        Assert(qPostDoh.Status == WfpLockStatus.Protected && qPostDoh.ActiveFilterKeys.Count == 13,
            "LIVE NATIVE WFP: Post-DoH state confirmed Protected with exact 13 KS filters");

        // Confirm 1.1.1.1:443 is IMMEDIATELY blocked again after RemoveBootstrapDoH()!
        bool reblockedAfterDoh = false;
        try
        {
            using var cli2 = new TcpClient();
            cli2.Connect(IPAddress.Parse("1.1.1.1"), 443);
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.AccessDenied)
        {
            reblockedAfterDoh = true;
        }
        Assert(reblockedAfterDoh,
            "LIVE KERNEL BLOCK PROOF: 1.1.1.1:443 immediately re-blocked by BFE (WSAEACCES) after RemoveBootstrapDoH");

        Assert(WfpKillSwitch.Enable(probeAppExe, ipC, 443, allowUdpToServer: false, log: Console.WriteLine),
            "LIVE NATIVE WFP: Atomic kernel transaction server switch verified exact 12/12 filter keys");
        var q2 = WfpKillSwitch.QueryStatus();
        Assert(q2.Status == WfpLockStatus.Protected && WfpKillSwitch.GetExpectedFilterKeys(false).SetEquals(q2.ActiveFilterKeys),
            "LIVE NATIVE WFP: Exact 12/12 TCP-only filter keys matched as Protected after atomic swap");
    }
    finally
    {
        bool removed = WfpKillSwitch.Remove(Console.WriteLine);
        _ = RunNetshWfp("wfp set options netevents=OFF");
        Assert(removed, "LIVE NATIVE WFP: WfpKillSwitch.Remove returned verified true");
    }

    var qAfter = WfpKillSwitch.QueryStatus();
    Assert(qAfter.Status == WfpLockStatus.Inactive && qAfter.ActiveFilterKeys.Count == 0,
        "LIVE NATIVE WFP: QueryStatus positively confirmed Inactive (0 filters remaining)");

    // Phase B: Live IPv6 leak-block + Strict firewall rules + unified InspectProtectionLocks()
    try
    {
        Assert(WindowsNetworkCleaner.EnableIpv6LeakBlock(),
            "LIVE WFP: EnableIpv6LeakBlock armed 2000::/3 rule");
        Assert(WindowsNetworkCleaner.ApplyStrictFirewallRules(),
            "LIVE WFP: ApplyStrictFirewallRules armed all 3 all-adapter DNS/DoT/STUN rules");

        var locks = WindowsNetworkCleaner.InspectProtectionLocks();
        Assert(locks.FirewallQuerySucceeded && !locks.KillSwitchActive && locks.Ipv6BlockActive && locks.StrictRulesActive,
            "LIVE WFP: InspectProtectionLocks detected IPv6 + Strict rules accurately");
    }
    finally
    {
        WindowsNetworkCleaner.RemoveIpv6LeakBlock();
        WindowsNetworkCleaner.RemoveStrictFirewallRules();
    }

    var afterLocks = WindowsNetworkCleaner.InspectProtectionLocks();
    Assert(!afterLocks.KillSwitchActive && !afterLocks.Ipv6BlockActive && !afterLocks.StrictRulesActive,
        "LIVE WFP: All firewall rules cleanly removed after integration test");
}
else
{
    Console.WriteLine("  [INFO] Not running elevated locally — live Native WFP BFE + Firewall tests execute automatically in elevated CI (windows-latest).");
}

Console.WriteLine($"\nALL {passed} OFFLINE SECURITY & COMPATIBILITY TESTS PASSED!");
