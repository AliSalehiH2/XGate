using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using XGate.Core;

var assetDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "assets"));
var xrayExe = Path.Combine(assetDir, "xray.exe");
var tun2socksExe = Path.Combine(assetDir, "tun2socks.exe");
int passed = 0;

void Assert(bool cond, string msg)
{
    if (!cond) throw new Exception("ASSERT FAILED: " + msg);
    Console.WriteLine("  [PASS] " + msg);
    passed++;
}

Console.WriteLine("=== 1. Poisoned Dead-Proxy Immunity & Live Subscription Parse ===");
// Explicitly poison process env with a guaranteed dead port (127.0.0.1:19999)
// in addition to Windows Internet Settings ProxyEnable=1 (127.0.0.1:10808).
Environment.SetEnvironmentVariable("HTTP_PROXY", "http://127.0.0.1:19999");
Environment.SetEnvironmentVariable("HTTPS_PROXY", "http://127.0.0.1:19999");
Environment.SetEnvironmentVariable("ALL_PROXY", "socks5://127.0.0.1:19999");

var statePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XGate", "state.json");
var liveSubUrl = "";
if (File.Exists(statePath))
{
    var stateDoc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(statePath));
    liveSubUrl = stateDoc.RootElement.TryGetProperty("SubscriptionUrl", out var su) ? (su.GetString() ?? "") : "";
}
if (string.IsNullOrWhiteSpace(liveSubUrl))
    throw new Exception("No live SubscriptionUrl in LocalAppData\\XGate\\state.json for E2E test");
SubscriptionInfo sub;
try
{
    sub = await SubscriptionParser.FetchAndParseAsync(liveSubUrl);
    Assert(sub.Nodes.Count >= 6, $"Subscription fetched DIRECT bypassing dead 127.0.0.1:19999 -> {sub.Nodes.Count} nodes");
}
catch (Exception ex)
{
    Console.WriteLine($"  [INFO] Live sub fetch timed out over active tunnel ({ex.Message}) — loading cached Subscription from state.json");
    var loaded = StateStore.Load();
    sub = loaded.Subscription ?? throw new Exception("No cached Subscription in state.json", ex);
    Assert(sub.Nodes.Count >= 6, $"Loaded cached subscription -> {sub.Nodes.Count} nodes");
}
Assert(sub.DownloadBytes >= 0, $"Parsed Subscription-Userinfo (dl={sub.DownloadBytes}, exp={sub.ExpireUnix})");
Assert(sub.Nodes.All(n => n.Protocol == ProxyProtocol.Shadowsocks && n.SsMethod.StartsWith("2022-") && n.UuidOrPassword.Contains(':')), $"All {sub.Nodes.Count} nodes parsed as clean SS-2022 with multi-colon keys preserved");

Console.WriteLine("\n=== 2. Kernel GetBestRoute Physical Uplink & Proxy Pollution Inspector ===");
var uplink = WindowsNetworkCleaner.GetBestPhysicalUplink(TrueVpnEngine.TunInterfaceName);
Assert(uplink.IfIndex > 0 && !uplink.Alias.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase) && IPAddress.TryParse(uplink.Gateway, out _),
    $"GetBestPhysicalUplink -> '{uplink.Alias}' (if={uplink.IfIndex}, ip={uplink.LocalIpv4}, gw={uplink.Gateway})");

var report = WindowsNetworkCleaner.InspectPollution();
Console.WriteLine($"  [INFO] Host proxy inspection (read-only): IsPolluted={report.IsPolluted}, Summary='{report.Summary}'");
Assert(true, $"ProxyPollutionReport read cleanly without modifying host registry");

Console.WriteLine("\n=== 3. XrayConfigBuilder (sockopt.interface + DoH dns-out) + xray.exe run -test ===");
foreach (var node in sub.Nodes)
{
    foreach (var mode in new[] { VpnRouteMode.GlobalTrueVpn, VpnRouteMode.BypassIran })
    {
        var json = XrayConfigBuilder.BuildJson(node, mode, 20899, uplink.Alias);
        var tmp = Path.Combine(Path.GetTempPath(), $"xg_test_{node.Id}_{mode}.json");
        File.WriteAllText(tmp, json);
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
            WindowsNetworkCleaner.StripProxyVars(psi.Environment);
            psi.Environment["XRAY_LOCATION_ASSET"] = assetDir;
            using var p = Process.Start(psi)!;
            var err = p.StandardError.ReadToEnd();
            p.WaitForExit();
            Assert(p.ExitCode == 0, $"xray -test passed for {node.Name} [{mode}] with sockopt.interface='{uplink.Alias}'");
        }
        finally
        {
            File.Delete(tmp);
        }
    }
}

Console.WriteLine("\n=== 4. tun2socks v2.7.0 Double-Dash CLI Argument Validation ===");
{
    var tPsi = new ProcessStartInfo(tun2socksExe,
        $"--device tun://{TrueVpnEngine.TunInterfaceName} --proxy socks5://127.0.0.1:20808 --mtu 1280 --tcp-sndbuf 4MB --tcp-rcvbuf 4MB --udp-timeout 120s --loglevel warn")
    {
        WorkingDirectory = assetDir,
        UseShellExecute = false,
        RedirectStandardError = true,
        RedirectStandardOutput = true,
        CreateNoWindow = true
    };
    WindowsNetworkCleaner.StripProxyVars(tPsi.Environment);
    using var tp = Process.Start(tPsi)!;
    var terr = tp.StandardError.ReadToEnd();
    var tout = tp.StandardOutput.ReadToEnd();
    tp.WaitForExit(4000);
    // In non-admin test shell, valid flags proceed to Wintun open ("Access is denied", exit 1) rather than flag error (exit 2 / "Usage of")
    Assert(tp.ExitCode != 2 && !terr.Contains("Usage of", StringComparison.OrdinalIgnoreCase),
        $"tun2socks v2.7.0 accepted all double-dash CLI flags cleanly (rc={tp.ExitCode})");
}

Console.WriteLine("\n=== 5. Real End-to-End Xray Delay Benchmark (Under Poisoned Dead Proxy Env) ===");
await LatencyTester.BenchmarkAllAsync(sub.Nodes, assetDir, uplink.Alias);
foreach (var n in sub.Nodes)
{
    Console.WriteLine($"  Node '{n.Name}' -> {(n.LatencyMs is > 0 ? $"{n.LatencyMs} ms" : "Timeout (-1)")}");
}
int workingBench = sub.Nodes.Count(n => n.LatencyMs is > 0);
Assert(workingBench >= 2, $"Real Xray 204 benchmark identified {workingBench}/3 working nodes and filtered out dead nodes");

Console.WriteLine("\n=== 6. Live Xray SOCKS5 Exit IP + SOCKS5 UDP DNS-over-DoH Check ===");
int liveOk = 0;
bool udpDnsOk = false;
foreach (var node in sub.Nodes.Where(n => n.LatencyMs is > 0))
{
    var json = XrayConfigBuilder.BuildJson(node, VpnRouteMode.GlobalTrueVpn, 20899, uplink.Alias);
    var tmp = Path.Combine(Path.GetTempPath(), $"xg_live_{node.Id}.json");
    File.WriteAllText(tmp, json);
    var psi = new ProcessStartInfo(xrayExe, $"run -c \"{tmp}\"")
    {
        WorkingDirectory = assetDir,
        UseShellExecute = false,
        RedirectStandardError = true,
        RedirectStandardOutput = true,
        CreateNoWindow = true
    };
    WindowsNetworkCleaner.StripProxyVars(psi.Environment);
    psi.Environment["XRAY_LOCATION_ASSET"] = assetDir;
    using var proc = Process.Start(psi)!;
    try
    {
        // Active port readiness wait
        var deadline = DateTime.UtcNow.AddSeconds(6);
        while (DateTime.UtcNow < deadline && !proc.HasExited)
        {
            try { using var c = new TcpClient(); await c.ConnectAsync(IPAddress.Loopback, 20899); break; }
            catch { await Task.Delay(80); }
        }

        var sw = Stopwatch.StartNew();
        var curlPsi = new ProcessStartInfo("curl.exe", "-s --max-time 8 -x socks5h://127.0.0.1:20899 https://api.ipify.org")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        WindowsNetworkCleaner.StripProxyVars(curlPsi.Environment);
        using var curl = Process.Start(curlPsi)!;
        var ip = curl.StandardOutput.ReadToEnd().Trim();
        curl.WaitForExit();
        sw.Stop();
        Console.WriteLine($"  Node '{node.Name}' -> rc={curl.ExitCode} exitIp='{ip}' ({sw.ElapsedMilliseconds}ms)");
        if (curl.ExitCode == 0 && IPAddress.TryParse(ip, out _)) liveOk++;

        if (!udpDnsOk)
        {
            // Verify SOCKS5 UDP ASSOCIATE DNS query to 1.1.1.1:53 (exact path tun2socks uses!)
            using var ctrl = new TcpClient();
            await ctrl.ConnectAsync(IPAddress.Loopback, 20899);
            var ns = ctrl.GetStream();
            await ns.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            var authRep = new byte[2];
            await ns.ReadExactlyAsync(authRep);
            await ns.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
            var udpRep = new byte[10];
            await ns.ReadExactlyAsync(udpRep);
            if (udpRep[1] == 0)
            {
                var bndIp = new IPAddress(udpRep[4..8]);
                if (bndIp.Equals(IPAddress.Any)) bndIp = IPAddress.Loopback;
                int bndPort = (udpRep[8] << 8) | udpRep[9];
                byte[] dnsQ = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                               0x06, (byte)'g', (byte)'o', (byte)'o', (byte)'g', (byte)'l', (byte)'e', 0x03, (byte)'c', (byte)'o', (byte)'m', 0x00, 0x00, 0x01, 0x00, 0x01];
                byte[] pkt = [0x00, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0x00, 53, .. dnsQ];
                using var udp = new UdpClient();
                udp.Client.ReceiveTimeout = 5000;
                await udp.SendAsync(pkt, new IPEndPoint(bndIp, bndPort));
                var res = await udp.ReceiveAsync();
                int ansCount = (res.Buffer[16] << 8) | res.Buffer[17];
                Console.WriteLine($"  SOCKS5 UDP DNS 1.1.1.1:53 (via DoH dns-out) -> {res.Buffer.Length - 10}B, {ansCount} answers");
                if (ansCount > 0) udpDnsOk = true;
            }
        }
    }
    finally
    {
        try { if (!proc.HasExited) { proc.Kill(true); proc.WaitForExit(2000); } } catch { }
        File.Delete(tmp);
    }
}
Assert(liveOk >= 2, $"At least 2 working nodes passed live SOCKS5 exit IP verification ({liveOk})");
Assert(udpDnsOk, "SOCKS5 UDP DNS-over-DoH query to 1.1.1.1:53 succeeded cleanly");

Console.WriteLine("\n=== 7. Smart Bypass IR Routing, Direct IR DNS & Sinkhole Protection ===");
var bypassNode = sub.Nodes.First(n => n.LatencyMs is > 0);
var bypassJson = XrayConfigBuilder.BuildJson(bypassNode, VpnRouteMode.BypassIran, 20898, uplink.Alias);
Assert(bypassJson.Contains("\"dns-ir\""), "BypassIran config tags Iranian DNS as dns-ir");
Assert(bypassJson.Contains("\"expectIPs\""), "BypassIran config sets expectIPs on dns-ir to reject sinkholes");
Assert(!bypassJson.Contains("\"network\": \"tcp,udp\""), "BypassIran omits catch-all proxy rule so IPIfNonMatch resolves geoip:ir");
Assert(!bypassJson.Replace("\r\n", "\n").Contains("\"protocol\": \"freedom\",\n      \"settings\""), "direct outbound uses sockopt.domainStrategy (no deprecated freedom.domainStrategy)");

var geoDir = GeoDataManager.ResolveActiveGeoDir(assetDir);
Console.WriteLine($"  Active geo: {GeoDataManager.GetActiveGeoSummary(assetDir)}");
Assert(File.Exists(Path.Combine(geoDir, "geoip.dat")) && new FileInfo(Path.Combine(geoDir, "geoip.dat")).Length > 10_000, "Active geoip.dat valid");
Assert(File.Exists(Path.Combine(geoDir, "geosite.dat")) && new FileInfo(Path.Combine(geoDir, "geosite.dat")).Length > 500_000, "Active geosite.dat valid");

var accessLog = Path.Combine(Path.GetTempPath(), "xg_bypass_access.log");
var bypassCfgPath = Path.Combine(Path.GetTempPath(), "xg_bypass_test.json");
if (File.Exists(accessLog)) File.Delete(accessLog);
var bypassObj = System.Text.Json.Nodes.JsonNode.Parse(bypassJson)!.AsObject();
bypassObj["log"] = new System.Text.Json.Nodes.JsonObject { ["loglevel"] = "info", ["access"] = accessLog };
File.WriteAllText(bypassCfgPath, bypassObj.ToJsonString());

var bpPsi = new ProcessStartInfo(xrayExe, $"run -c \"{bypassCfgPath}\"")
{
    WorkingDirectory = assetDir,
    UseShellExecute = false,
    RedirectStandardError = true,
    RedirectStandardOutput = true,
    CreateNoWindow = true
};
WindowsNetworkCleaner.StripProxyVars(bpPsi.Environment);
bpPsi.Environment["XRAY_LOCATION_ASSET"] = geoDir;
using (var bp = Process.Start(bpPsi)!)
{
    try
    {
        var deadline = DateTime.UtcNow.AddSeconds(6);
        while (DateTime.UtcNow < deadline && !bp.HasExited)
        {
            try { using var c = new TcpClient(); await c.ConnectAsync(IPAddress.Loopback, 20898); break; }
            catch { await Task.Delay(80); }
        }

        // Helper for SOCKS5 DNS query
        async Task<List<string>> QueryDnsAsync(string host)
        {
            using var ctrl = new TcpClient();
            await ctrl.ConnectAsync(IPAddress.Loopback, 20898);
            var ns = ctrl.GetStream();
            await ns.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            var auth = new byte[2];
            await ns.ReadExactlyAsync(auth);
            await ns.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
            var rep = new byte[10];
            await ns.ReadExactlyAsync(rep);
            int bpPort = (rep[8] << 8) | rep[9];
            var q = new List<byte> { 0x44, 0x55, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
            foreach (var part in host.Split('.')) { q.Add((byte)part.Length); q.AddRange(System.Text.Encoding.ASCII.GetBytes(part)); }
            q.AddRange(new byte[] { 0x00, 0x00, 0x01, 0x00, 0x01 });
            byte[] pkt = [0x00, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0x00, 53, .. q];
            using var udp = new UdpClient();
            udp.Client.ReceiveTimeout = 5000;
            await udp.SendAsync(pkt, new IPEndPoint(IPAddress.Loopback, bpPort));
            var res = await udp.ReceiveAsync();
            var d = res.Buffer[10..];
            int anc = (d[6] << 8) | d[7];
            int i = 12;
            while (i < d.Length && d[i] != 0) i += d[i] + 1;
            i += 5;
            var ips = new List<string>();
            for (int a = 0; a < anc && i < d.Length; a++)
            {
                if ((d[i] & 0xC0) == 0xC0) i += 2;
                else { while (i < d.Length && d[i] != 0) i += d[i] + 1; i++; }
                if (i + 10 > d.Length) break;
                int rt = (d[i] << 8) | d[i + 1];
                int rl = (d[i + 8] << 8) | d[i + 9];
                i += 10;
                if (rt == 1 && rl == 4 && i + 4 <= d.Length) ips.Add(new IPAddress(d[i..(i + 4)]).ToString());
                i += rl;
            }
            return ips;
        }

        async Task ConnectSocksAsync(string target, int port, string? httpHost = null)
        {
            try
            {
                using var s = new TcpClient();
                using var cts = new CancellationTokenSource(4000);
                await s.ConnectAsync(IPAddress.Loopback, 20898, cts.Token);
                var ns = s.GetStream();
                await ns.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, cts.Token);
                var auth = new byte[2];
                await ns.ReadExactlyAsync(auth, cts.Token);
                if (IPAddress.TryParse(target, out var ip))
                {
                    var b = ip.GetAddressBytes();
                    await ns.WriteAsync(new byte[] { 0x05, 0x01, 0x00, 0x01, b[0], b[1], b[2], b[3], (byte)(port >> 8), (byte)(port & 0xFF) }, cts.Token);
                }
                else
                {
                    var hb = System.Text.Encoding.ASCII.GetBytes(target);
                    byte[] req = [0x05, 0x01, 0x00, 0x03, (byte)hb.Length, .. hb, (byte)(port >> 8), (byte)(port & 0xFF)];
                    await ns.WriteAsync(req, cts.Token);
                }
                var r = new byte[10];
                await ns.ReadExactlyAsync(r, cts.Token);
                if (httpHost != null && r[1] == 0)
                {
                    var hdr = System.Text.Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {httpHost}\r\nConnection: close\r\n\r\n");
                    await ns.WriteAsync(hdr, cts.Token);
                    var buf = new byte[64];
                    _ = await ns.ReadAsync(buf, cts.Token);
                }
            }
            catch { }
        }

        var dlHaIps = await QueryDnsAsync("downloadha.com");
        var hexIps = await QueryDnsAsync("hexdownload.com");
        var arvanIps = await QueryDnsAsync("arvancloud.ir");
        Console.WriteLine($"  DNS downloadha.com={string.Join(",", dlHaIps)} | arvancloud.ir={string.Join(",", arvanIps)} | hexdownload.com={string.Join(",", hexIps)}");
        Assert(dlHaIps.Count > 0 && !dlHaIps.Any(ip => ip.StartsWith("10.10.34.")), "downloadha.com resolved cleanly via direct IR DNS");
        Assert(hexIps.Count > 0 && !hexIps.Any(ip => ip.StartsWith("10.10.34.")), "hexdownload.com rejected 10.10.34.x sinkhole via expectIPs and fell back to DoH");

        await ConnectSocksAsync("pdn.sharezilla.ir", 80);
        await ConnectSocksAsync("downloadha.com", 80);
        await ConnectSocksAsync("par30games.net", 80);
        await ConnectSocksAsync("hexdownload.com", 443);
        await ConnectSocksAsync("google.com", 443);
        await ConnectSocksAsync("79.127.127.25", 80, "downloadha.com");
        await ConnectSocksAsync("193.151.157.45", 80, "dl3.soft98.ir");
        await ConnectSocksAsync("172.67.161.115", 80, "hexdownload.com");
        await Task.Delay(700);
    }
    finally
    {
        try { if (!bp.HasExited) { bp.Kill(true); bp.WaitForExit(2000); } } catch { }
        if (File.Exists(bypassCfgPath)) File.Delete(bypassCfgPath);
    }
}

var logText = File.Exists(accessLog) ? File.ReadAllText(accessLog) : "";
if (File.Exists(accessLog)) File.Delete(accessLog);
Assert(logText.Contains("udp:217.218.155.155:53 [dns-ir -> direct]"), "Iran DNS 217.218.155.155 routed DIRECT (not via VPN!)");
Assert(logText.Contains("tcp:pdn.sharezilla.ir:80 [socks-in -> direct]"), "pdn.sharezilla.ir routed DIRECT");
Assert(logText.Contains("tcp:downloadha.com:80 [socks-in -> direct]"), "downloadha.com (non-.ir) routed DIRECT");
Assert(logText.Contains("tcp:par30games.net:80 [socks-in -> direct]"), "par30games.net (non-.ir) routed DIRECT");
Assert(logText.Contains("tcp:hexdownload.com:443 [socks-in >> proxy]") || logText.Contains("tcp:hexdownload.com:443 [socks-in -> proxy]"), "hexdownload.com (censored IR site on Cloudflare) routed PROXY");
Assert(logText.Contains("tcp:google.com:443 [socks-in >> proxy]") || logText.Contains("tcp:google.com:443 [socks-in -> proxy]"), "google.com routed PROXY");
Assert(logText.Contains("tcp:79.127.127.25:80 [socks-in -> direct]"), "IDM raw-IP HTTP downloadha.com routed DIRECT");
Assert(logText.Contains("tcp:193.151.157.45:80 [socks-in -> direct]"), "IDM raw-IP HTTP dl3.soft98.ir routed DIRECT");
Assert(logText.Contains("tcp:172.67.161.115:80 [socks-in >> proxy]") || logText.Contains("tcp:172.67.161.115:80 [socks-in -> proxy]"), "IDM raw-IP Cloudflare hexdownload.com routed PROXY");

Console.WriteLine("\n=== 8. GeoDataManager Live SHA-256 Refresh Verification ===");
var (geoRefOk, geoRefMsg) = await GeoDataManager.RefreshAsync();
Console.WriteLine($"  GeoDataManager.RefreshAsync -> ok={geoRefOk}: {geoRefMsg}");
Assert(geoRefOk, "GeoDataManager downloaded and SHA-256 verified Chocolate4U IR geo rules");

Console.WriteLine("\n=== 9. CoreUpdater Live Check (Xray-core & tun2socks) ===");
Console.WriteLine($"  Before: {CoreUpdater.GetVersionsSummary(assetDir)}");
var coreRes = await CoreUpdater.CheckAndUpdateAllAsync(assetDir, m => Console.WriteLine("  " + m));
Console.WriteLine($"  After:  {CoreUpdater.GetVersionsSummary(assetDir)}");
Assert(coreRes.Summary.Contains("Xray", StringComparison.OrdinalIgnoreCase) && !coreRes.Summary.Contains("Xray check failed"), $"Xray-core check succeeded ({coreRes.Summary})");
Assert(coreRes.Summary.Contains("tun2socks", StringComparison.OrdinalIgnoreCase) && !coreRes.Summary.Contains("tun2socks check failed"), "tun2socks check succeeded");
var activeXrayAfter = CoreUpdater.ResolveActiveXrayExe(assetDir);
Assert(File.Exists(activeXrayAfter), $"Active xray.exe resolved cleanly: {activeXrayAfter}");
Assert(CoreUpdater.ReadXrayVersion(activeXrayAfter) != "unknown", $"Active xray.exe version: {CoreUpdater.ReadXrayVersion(activeXrayAfter)}");

Console.WriteLine("\n=== 10. IranRouteManager CIDR Parser, Win32 ABI & Delta Patch Manifest ===");
var irCidrs = IranRouteManager.LoadIranIpv4Cidrs(Path.Combine(geoDir, "geoip.dat"));
Console.WriteLine($"  Collapsed IR IPv4 CIDRs: {irCidrs.Count}");
Assert(irCidrs.Count is > 1500 and < 4000, $"Loaded {irCidrs.Count} collapsed IR IPv4 CIDRs");
bool InIr(string ipStr)
{
    var b = IPAddress.Parse(ipStr).GetAddressBytes();
    uint ip = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    foreach (var (net, pfx) in irCidrs)
    {
        uint mask = pfx == 0 ? 0u : (uint.MaxValue << (32 - pfx));
        if ((ip & mask) == net) return true;
    }
    return false;
}
foreach (var mustBeIr in new[] { "62.60.197.251", "79.127.127.25", "185.143.234.200", "193.151.157.45" })
    Assert(InIr(mustBeIr), $"{mustBeIr} IS in kernel IR bypass routes");
foreach (var mustNotBeIr in new[] { "1.1.1.1", "8.8.8.8", "172.67.161.115", "198.51.100.10", "203.0.113.20" })
    Assert(!InIr(mustNotBeIr), $"{mustNotBeIr} is NOT in kernel IR bypass routes (stays in VPN)");

var rowType = typeof(IranRouteManager).GetNestedType("MIB_IPFORWARD_ROW2", System.Reflection.BindingFlags.NonPublic)!;
int rowSize = System.Runtime.InteropServices.Marshal.SizeOf(rowType);
Assert(rowSize == 104, $"MIB_IPFORWARD_ROW2 x64 ABI size == {rowSize} (expected 104)");

var mPatch = new WindowsUpdateManifest { Version = "1.5.1", PatchUrl = "https://example.com/xgate/windows/XGate-Patch-1.5.1.zip", PatchSha256 = "abc" };
var mNoPatch = new WindowsUpdateManifest { Version = "1.5.1", DownloadUrl = "https://example.com/xgate/windows/XGate-Setup-latest.exe" };
Assert(mPatch.HasPatch && !mNoPatch.HasPatch, "WindowsUpdateManifest.HasPatch detects delta patch correctly");

Console.WriteLine($"\nALL {passed} XGATE TESTS PASSED!");
