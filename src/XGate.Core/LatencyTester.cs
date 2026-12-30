using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace XGate.Core;

public static class LatencyTester
{
    public static async Task<int?> MeasureTcpAsync(string host, int port, int timeoutMs = 2500)
    {
        try
        {
            using var cli = new TcpClient();
            var sw = Stopwatch.StartNew();
            using var cts = new CancellationTokenSource(timeoutMs);
            await cli.ConnectAsync(host, port, cts.Token);
            sw.Stop();
            return (int)Math.Round(sw.Elapsed.TotalMilliseconds);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Measures true end-to-end HTTP 204 delay through an ephemeral Xray-core SOCKS5 instance.
    /// Completely ignores Windows System Proxy and detects dead upstream nodes behind live relays.
    /// </summary>
    public static async Task<int?> MeasureRealXrayDelayAsync(
        ServerNode node,
        string assetDir,
        int localPort,
        string? physicalInterfaceAlias = null,
        int timeoutMs = 8000)
    {
        var xrayExe = CoreUpdater.ResolveActiveXrayExe(assetDir);
        if (!File.Exists(xrayExe))
            return await MeasureTcpAsync(node.Host, node.Port, timeoutMs);

        var tmpCfg = Path.Combine(Path.GetTempPath(), $"xg_ping_{node.Id}_{localPort}.json");
        Process? proc = null;
        try
        {
            var json = XrayConfigBuilder.BuildJson(node, VpnRouteMode.GlobalTrueVpn, localPort, physicalInterfaceAlias);
            await File.WriteAllTextAsync(tmpCfg, json);

            var psi = new ProcessStartInfo(xrayExe, $"run -c \"{tmpCfg}\"")
            {
                WorkingDirectory = assetDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            WindowsNetworkCleaner.StripProxyVars(psi.Environment);
            psi.Environment["XRAY_LOCATION_ASSET"] = GeoDataManager.ResolveActiveGeoDir(assetDir);

            proc = Process.Start(psi);
            if (proc == null) return null;

            // Wait for local SOCKS5 port to start accepting connections (up to 3s)
            var readyDeadline = DateTime.UtcNow.AddSeconds(3);
            bool listening = false;
            while (DateTime.UtcNow < readyDeadline)
            {
                if (proc.HasExited) return null;
                try
                {
                    using var probe = new TcpClient();
                    using var cts = new CancellationTokenSource(200);
                    await probe.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
                    listening = true;
                    break;
                }
                catch
                {
                    await Task.Delay(80);
                }
            }
            if (!listening) return null;

            // Measure real end-to-end HTTP 204 request exclusively via this ephemeral SOCKS5 port
            using var handler = new SocketsHttpHandler
            {
                UseProxy = true,
                Proxy = new WebProxy($"socks5://127.0.0.1:{localPort}"),
                ConnectTimeout = TimeSpan.FromMilliseconds(timeoutMs),
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, _, _, _) => true
                }
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };

            var sw = Stopwatch.StartNew();
            using var resp = await http.GetAsync("https://www.gstatic.com/generate_204");
            sw.Stop();
            if ((int)resp.StatusCode is >= 200 and < 400)
                return Math.Max(1, (int)Math.Round(sw.Elapsed.TotalMilliseconds));

            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            try
            {
                if (proc != null)
                {
                    if (!proc.HasExited) { proc.Kill(true); proc.WaitForExit(1000); }
                    proc.Dispose();
                }
            }
            catch { }
            try { if (File.Exists(tmpCfg)) File.Delete(tmpCfg); } catch { }
        }
    }

    public static async Task BenchmarkAllAsync(IEnumerable<ServerNode> nodes, string? assetDir = null, string? physicalInterfaceAlias = null)
    {
        var list = nodes.ToList();
        if (string.IsNullOrWhiteSpace(assetDir) || !File.Exists(Path.Combine(assetDir, "xray.exe")))
        {
            await Task.WhenAll(list.Select(async n => n.LatencyMs = (await MeasureTcpAsync(n.Host, n.Port)) ?? -1));
            return;
        }

        using var sem = new SemaphoreSlim(3);
        var tasks = list.Select(async (n, idx) =>
        {
            await sem.WaitAsync();
            try
            {
                n.LatencyMs = (await MeasureRealXrayDelayAsync(n, assetDir, 20910 + (idx % 40), physicalInterfaceAlias)) ?? -1;
            }
            finally
            {
                sem.Release();
            }
        });
        await Task.WhenAll(tasks);
    }
}
