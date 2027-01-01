using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace XGate.Core;

public sealed record AutoTuneResult(
    bool UnsafeTurboRequested,
    int PathMtu,
    int RecommendedMtu,
    string RecommendedTcpBuffer,
    bool RecommendedBlockQuic,
    bool RecommendedKillSwitch,
    int AvgRttMs,
    int JitterMs,
    int PacketLossPct,
    string ProbeTarget,
    ServerNode? BestNode);

/// <summary>
/// Real-world network Auto-Tuner: discovers unfragmented path MTU via ICMP DF probes,
/// measures RTT/jitter/packet loss, recommends optimal TUN MTU + TCP buffer + QUIC policy
/// for either Safe Mode or opt-in Unsafe Turbo Mode, and streams per-node latency results live.
/// </summary>
public static partial class ConnectionTuner
{
    private static readonly string PingExe = Path.Combine(Environment.SystemDirectory, "ping.exe");
    private static readonly int[] CandidatePathMtus = [1500, 1460, 1420, 1360, 1280];

    [GeneratedRegex(@"[=<]\s*(\d+)\s*ms", RegexOptions.IgnoreCase)]
    private static partial Regex RttRegex();

    [GeneratedRegex(@"\((\d+)%\s*loss\)", RegexOptions.IgnoreCase)]
    private static partial Regex LossRegex();

    public static async Task<AutoTuneResult> RunAsync(
        IReadOnlyList<ServerNode> nodes,
        bool unsafeTurboMode,
        string assetDir,
        string? physicalInterfaceAlias = null,
        Action<string>? onProgress = null,
        Action<ServerNode>? onNodeTested = null,
        CancellationToken ct = default)
    {
        string target = PickProbeTarget(nodes);
        onProgress?.Invoke($"Discovering Path MTU against {target}…");
        int pathMtu = await DiscoverPathMtuAsync(target, onProgress, ct);

        onProgress?.Invoke($"Measuring RTT, jitter & packet loss ({target})…");
        var (avgRtt, jitter, lossPct) = await MeasureQualityAsync(target, count: 4, ct);

        var (recMtu, recBuf, recBlockQuic, recKs) = RecommendProfile(pathMtu, avgRtt, lossPct, unsafeTurboMode);

        ServerNode? bestNode = null;
        if (nodes.Count > 0 && !ct.IsCancellationRequested)
        {
            onProgress?.Invoke($"Testing {nodes.Count} server(s) live…");
            await LatencyTester.BenchmarkAllAsync(nodes, assetDir, physicalInterfaceAlias, onNodeTested);
            bestNode = nodes.Where(n => n.LatencyMs is > 0).OrderBy(n => n.LatencyMs).FirstOrDefault();
        }

        return new AutoTuneResult(
            UnsafeTurboRequested: unsafeTurboMode,
            PathMtu: pathMtu,
            RecommendedMtu: recMtu,
            RecommendedTcpBuffer: recBuf,
            RecommendedBlockQuic: recBlockQuic,
            RecommendedKillSwitch: recKs,
            AvgRttMs: avgRtt,
            JitterMs: jitter,
            PacketLossPct: lossPct,
            ProbeTarget: target,
            BestNode: bestNode);
    }

    public static (int Mtu, string TcpBuffer, bool BlockQuic, bool KillSwitch) RecommendProfile(
        int discoveredPathMtu,
        int avgRttMs,
        int packetLossPct,
        bool unsafeTurboMode)
    {
        // Account for Xray/VLESS/TCP/IP outer framing (~60-80B) so inner Wintun packets don't fragment.
        int effectiveMax = discoveredPathMtu - 64;
        int mtu = effectiveMax >= 1420 ? 1420
                : effectiveMax >= 1360 ? 1360
                : 1280;

        if (!unsafeTurboMode)
        {
            // Safe mode keeps conservative ceiling and prefers stability on lossy links.
            if (packetLossPct >= 25) mtu = 1280;
            string safeBuf = packetLossPct >= 25 ? "1MB" : (avgRttMs >= 160 && packetLossPct == 0 ? "4MB" : "2MB");
            return (mtu, safeBuf, BlockQuic: true, KillSwitch: true);
        }

        // Unsafe Turbo mode pushes higher MTU/buffers when the path supports it cleanly.
        if (discoveredPathMtu >= 1500 && packetLossPct == 0) mtu = 1420;
        else if (packetLossPct >= 25) mtu = Math.Min(mtu, 1320);
        string turboBuf = packetLossPct >= 25 ? "2MB" : "4MB";
        return (mtu, turboBuf, BlockQuic: false, KillSwitch: false);
    }

    private static string PickProbeTarget(IReadOnlyList<ServerNode> nodes)
    {
        var numeric = nodes.FirstOrDefault(n => System.Net.IPAddress.TryParse(n.Host, out var ip) &&
            ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
        return numeric != null ? numeric.Host : "1.1.1.1";
    }

    private static async Task<int> DiscoverPathMtuAsync(string target, Action<string>? onProgress, CancellationToken ct)
    {
        foreach (int mtu in CandidatePathMtus)
        {
            ct.ThrowIfCancellationRequested();
            int payload = mtu - 28; // 20B IPv4 + 8B ICMP header
            onProgress?.Invoke($"Testing Path MTU {mtu} ({payload}B DF) on {target}…");
            var (rc, output) = await RunPingAsync($"-n 1 -w 1100 -f -l {payload} {target}", ct);
            if (rc == 0 &&
                !output.Contains("fragmented", StringComparison.OrdinalIgnoreCase) &&
                !output.Contains("too large", StringComparison.OrdinalIgnoreCase) &&
                output.Contains("TTL=", StringComparison.OrdinalIgnoreCase))
            {
                onProgress?.Invoke($"Path MTU {mtu} OK (unfragmented)!");
                return mtu;
            }
        }
        onProgress?.Invoke("Path MTU fallback: 1280");
        return 1280;
    }

    private static async Task<(int AvgRttMs, int JitterMs, int LossPct)> MeasureQualityAsync(string target, int count, CancellationToken ct)
    {
        var (rc, output) = await RunPingAsync($"-n {count} -w 1200 {target}", ct);
        if (rc < 0 || string.IsNullOrWhiteSpace(output))
            return (0, 0, 100);

        var rtts = new List<int>();
        foreach (Match m in RttRegex().Matches(output))
        {
            if (int.TryParse(m.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ms))
                rtts.Add(ms);
        }

        int lossPct = rtts.Count == 0 ? 100 : (int)Math.Round(100.0 * Math.Max(0, count - rtts.Count) / count);
        var lossMatch = LossRegex().Match(output);
        if (lossMatch.Success && int.TryParse(lossMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedLoss))
            lossPct = parsedLoss;

        if (rtts.Count == 0)
            return (0, 0, lossPct);

        double avg = rtts.Average();
        double jitter = 0;
        if (rtts.Count > 1)
        {
            double diffSum = 0;
            for (int i = 1; i < rtts.Count; i++)
                diffSum += Math.Abs(rtts[i] - rtts[i - 1]);
            jitter = diffSum / (rtts.Count - 1);
        }

        return ((int)Math.Round(avg), (int)Math.Round(jitter), lossPct);
    }

    private static async Task<(int ExitCode, string Output)> RunPingAsync(string args, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo(PingExe, args)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return (-1, "");
            var outTask = proc.StandardOutput.ReadToEndAsync(ct);
            var errTask = proc.StandardError.ReadToEndAsync(ct);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(8));
            await proc.WaitForExitAsync(timeoutCts.Token);
            return (proc.ExitCode, await outTask + "\n" + await errTask);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return (-1, "");
        }
    }
}
