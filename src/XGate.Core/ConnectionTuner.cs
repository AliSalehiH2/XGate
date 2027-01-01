using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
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
    ServerNode? BestNode,
    bool MtuProbeInconclusive = false);

/// <summary>
/// Real-world network Auto-Tuner: discovers unfragmented path MTU via ICMP DF probes
/// against the selected/active server (with domain-to-IPv4 resolution),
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
        CancellationToken ct = default,
        ServerNode? preferredNode = null)
    {
        string target = await PickProbeTargetAsync(nodes, preferredNode, ct);
        onProgress?.Invoke($"Discovering Path MTU against {target}…");
        var (pathMtu, mtuInconclusive) = await DiscoverPathMtuAsync(target, onProgress, ct);

        onProgress?.Invoke($"Measuring RTT, jitter & packet loss ({target})…");
        var (avgRtt, jitter, lossPct) = await MeasureQualityAsync(target, count: 6, ct);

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
            BestNode: bestNode,
            MtuProbeInconclusive: mtuInconclusive);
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
            string safeBuf;
            if (packetLossPct >= 25) safeBuf = "1MB";
            else if (avgRttMs >= 160 && packetLossPct == 0) safeBuf = "4MB";
            else safeBuf = "2MB";
            return (mtu, safeBuf, BlockQuic: true, KillSwitch: true);
        }

        // Unsafe Turbo mode pushes higher MTU/buffers when the path supports it cleanly.
        if (discoveredPathMtu >= 1500 && packetLossPct == 0) mtu = 1420;
        else if (packetLossPct >= 25) mtu = Math.Min(mtu, 1320);
        string turboBuf = packetLossPct >= 25 ? "2MB" : "4MB";
        return (mtu, turboBuf, BlockQuic: false, KillSwitch: false);
    }

    public static bool IsUsableProbeIpv4(IPAddress? ip)
    {
        if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast)) return false;
        var b = ip.GetAddressBytes();
        if (b[0] == 0 || b[0] >= 224) return false; // unspecified or multicast/reserved
        return true;
    }

    private static async Task<string> PickProbeTargetAsync(
        IReadOnlyList<ServerNode> nodes,
        ServerNode? preferredNode,
        CancellationToken ct)
    {
        var ordered = new List<ServerNode>();
        if (preferredNode != null) ordered.Add(preferredNode);
        foreach (var n in nodes)
        {
            if (preferredNode == null || !string.Equals(n.Id, preferredNode.Id, StringComparison.Ordinal))
                ordered.Add(n);
        }

        foreach (var node in ordered)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(node.Host)) continue;
            if (IPAddress.TryParse(node.Host.Trim(), out var literal) && IsUsableProbeIpv4(literal))
                return literal.ToString();

            try
            {
                using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                dnsCts.CancelAfter(TimeSpan.FromSeconds(2.5));
                var addrs = await Dns.GetHostAddressesAsync(node.Host.Trim(), AddressFamily.InterNetwork, dnsCts.Token);
                var usable = addrs.FirstOrDefault(IsUsableProbeIpv4);
                if (usable != null) return usable.ToString();
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Try next node or fall back to 1.1.1.1.
            }
        }
        return "1.1.1.1";
    }

    private static async Task<(int PathMtu, bool Inconclusive)> DiscoverPathMtuAsync(string target, Action<string>? onProgress, CancellationToken ct)
    {
        const int attemptsPerMtu = 2;
        foreach (int mtu in CandidatePathMtus)
        {
            ct.ThrowIfCancellationRequested();
            int payload = mtu - 28; // 20B IPv4 + 8B ICMP header
            onProgress?.Invoke($"Testing Path MTU {mtu} ({payload}B DF) on {target}…");
            for (int attempt = 1; attempt <= attemptsPerMtu; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                var (rc, output) = await RunPingAsync($"-n 1 -w 1100 -f -l {payload} {target}", ct);
                if (rc == 0 &&
                    !output.Contains("fragmented", StringComparison.OrdinalIgnoreCase) &&
                    !output.Contains("too large", StringComparison.OrdinalIgnoreCase) &&
                    output.Contains("TTL=", StringComparison.OrdinalIgnoreCase))
                {
                    onProgress?.Invoke($"Path MTU {mtu} OK (unfragmented)!");
                    return (mtu, false);
                }
                // Don't retry if router explicitly returned DF fragmentation needed.
                if (output.Contains("fragmented", StringComparison.OrdinalIgnoreCase) ||
                    output.Contains("too large", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
            }
        }
        onProgress?.Invoke("Path MTU inconclusive (ICMP blocked or dropped) — using safe fallback 1280");
        return (1280, true);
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
