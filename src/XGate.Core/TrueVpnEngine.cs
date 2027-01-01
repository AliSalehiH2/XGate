using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace XGate.Core;

public enum OrbPrimaryAction
{
    Connect,
    Disconnect,
    ReconnectUnderKillSwitch
}

/// <summary>
/// True OS-Level VPN Engine powered by Xray-core + tun2socks v2.7 + Wintun.
/// Completely independent of Windows Internet Settings (WinINet System Proxy),
/// WinHTTP, and Proxy Environment Variables. Requires Administrator privileges.
/// </summary>
public sealed class TrueVpnEngine : IDisposable
{
    public const string TunInterfaceName = "XGate-VPN";
    public const int TunMtu = 1360;
    public const string TunTcpBufferSize = "2MB";
    public const int TurboTunMtu = 1420;
    public const string TurboTunTcpBufferSize = "4MB";
    private const string TunLocalIp = "198.18.0.1";
    private const string TunGatewayIp = "198.18.0.2";
    private const string TunMask = "255.255.255.252";

    private readonly string _assetDir;
    private readonly string _dataDir;
    private readonly ConcurrentQueue<string> _logs = new();
    private readonly SemaphoreSlim _opLock = new(1, 1);

    private Process? _xrayProc;
    private Process? _tunProc;
    private CancellationTokenSource? _watchdogCts;
    private string? _bypassServerIp;
    private string? _strictLockedAlias;
    private string? _activeUplinkGateway;
    private string? _activeConfigPath;
    private List<IPAddress> _activeAllowedServerIps = [];
    private long _prevRx;
    private long _prevTx;
    private DateTime _prevSampleUtc = DateTime.UtcNow;
    private bool _disposing;
    private bool _killSwitchActive;
    private bool _ipv6BlockArmedThisSession;
    private bool _didNetworkBackupThisSession;

    public string AssetDir => _assetDir;
    public EngineState State { get; private set; } = EngineState.Disconnected;
    public bool IsConnected { get; private set; }
    public bool IsReconnecting { get; private set; }
    public bool KillSwitchEnabled { get; set; } = true;
    public bool BlockQuic { get; set; } = true;
    public bool TurboFastMode { get; set; }
    public int? CustomTunMtu { get; set; }
    public string? CustomTcpBufferSize { get; set; }
    public bool IsActiveSessionTurbo { get; private set; }
    public bool IsKillSwitchActive => _killSwitchActive;
    public WfpLockStatus LastWfpStatus { get; private set; } = WfpLockStatus.Inactive;
    public string? LastDisconnectWarning { get; private set; }
    public int ReconnectCount { get; private set; }
    public ServerNode? ActiveNode { get; private set; }
    public VpnRouteMode ActiveRouteMode { get; private set; }
    public string? VerifiedExitIp { get; private set; }
    public bool IsExitVerified { get; private set; }
    public string? ActivePhysicalAlias { get; private set; }
    public long ConnectedSinceUnix { get; private set; }
    public long RxBytes { get; private set; }
    public long TxBytes { get; private set; }
    public long RxRateBps { get; private set; }
    public long TxRateBps { get; private set; }
    public event Action<string>? StatusChanged;
    public event Action<EngineState, string>? EngineStateChanged;

    public TrueVpnEngine()
    {
        WindowsNetworkCleaner.StripProcessProxyEnvironment();

        var baseDir = AppContext.BaseDirectory;
        _assetDir = File.Exists(Path.Combine(baseDir, "xray.exe"))
            ? baseDir
            : Path.Combine(baseDir, "assets");
        _dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XGate");
        Directory.CreateDirectory(_dataDir);

        // Keep constructor instantaneous on the UI thread (zero route.exe / powershell.exe spawns here).
        // Orphan process cleanup, stale route cleanup, and prior crash-lock inspection run asynchronously in InitializeStartupAsync().
        Log("[Engine] XGate True-VPN initialized (Admin Wintun, strict TLS, non-blocking startup).");
    }

    /// <summary>
    /// Deterministic action resolver for the main Connect/Disconnect Orb.
    /// When the Kill Switch is armed while disconnected, tapping the orb ALWAYS reconnects
    /// (keeping traffic locked) — NEVER silently releases the Kill Switch.
    /// </summary>
    public static OrbPrimaryAction ResolveOrbAction(bool isConnected, bool isReconnecting, bool isKillSwitchActive)
    {
        if (isConnected || isReconnecting) return OrbPrimaryAction.Disconnect;
        if (isKillSwitchActive) return OrbPrimaryAction.ReconnectUnderKillSwitch;
        return OrbPrimaryAction.Connect;
    }

    /// <summary>
    /// Deterministic engine state transition when a connect/switch attempt fails.
    /// Preserves EngineState.ConnectionLost whenever the Kill Switch remains armed.
    /// </summary>
    public static (EngineState State, string Note) EvaluateConnectFailureState(bool keepKillSwitchLocked) =>
        keepKillSwitchLocked
            ? (EngineState.ConnectionLost, "Switch Failed · Kill Switch Active (Tap orb to reconnect or click Release Kill Switch)")
            : (EngineState.Disconnected, "Disconnected");

    /// <summary>
    /// Resolves effective TUN, firewall, and cleanup behavior for a session.
    /// Opt-in Turbo Fast Mode (ignored in StrictAntiLeak) prioritizes instant connect/switch and raw speed
    /// by skipping WFP Kill Switch, IPv6/Strict firewall spawns, proxy backup/cleanup, and blocking exit probes.
    /// </summary>
    public static int SanitizeMtu(int? candidate, int fallback) =>
        candidate is >= 1280 and <= 1500 ? candidate.Value : fallback;

    public static string SanitizeTcpBuffer(string? candidate, string fallback) =>
        candidate is "1MB" or "2MB" or "4MB" ? candidate : fallback;

    public static (int Mtu, string TcpBufferSize, bool BlockQuic, bool EnforceFirewallAndKillSwitch, bool EnforceCleanNetwork, bool BlockingExitProbe) ResolveSessionProfile(
        bool turboFastMode,
        VpnRouteMode routeMode,
        bool blockQuic,
        int? customMtu = null,
        string? customTcpBufferSize = null)
    {
        if (turboFastMode && routeMode != VpnRouteMode.StrictAntiLeak)
        {
            return (
                Mtu: SanitizeMtu(customMtu, TurboTunMtu),
                TcpBufferSize: SanitizeTcpBuffer(customTcpBufferSize, TurboTunTcpBufferSize),
                BlockQuic: false,
                EnforceFirewallAndKillSwitch: false,
                EnforceCleanNetwork: false,
                BlockingExitProbe: false);
        }

        return (
            Mtu: SanitizeMtu(customMtu, TunMtu),
            TcpBufferSize: SanitizeTcpBuffer(customTcpBufferSize, TunTcpBufferSize),
            BlockQuic: routeMode == VpnRouteMode.StrictAntiLeak || blockQuic,
            EnforceFirewallAndKillSwitch: true,
            EnforceCleanNetwork: true,
            BlockingExitProbe: true);
    }

    /// <summary>
    /// Enforces fail-closed protection preconditions before XGate may enter a Connected state.
    /// Throws an explicit InvalidOperationException if any required firewall/leak-block mechanism failed to arm.
    /// </summary>
    public static void EnforceProtectionPreconditions(
        bool ipv6LeakBlockArmed,
        bool killSwitchRequired,
        bool killSwitchArmed,
        bool strictRequired,
        bool strictArmed)
    {
        if (!ipv6LeakBlockArmed)
            throw new InvalidOperationException("Protection failed: outbound IPv6 leak-block rule could not be armed. Connection aborted fail-closed.");
        if (killSwitchRequired && !killSwitchArmed)
            throw new InvalidOperationException("Protection failed: native WFP Kill Switch could not be armed. Connection aborted fail-closed.");
        if (strictRequired && !strictArmed)
            throw new InvalidOperationException("Protection failed: Strict Anti-Leak firewall rules could not be armed. Connection aborted fail-closed.");
    }

    /// <summary>
    /// Pure deterministic evaluator for disconnect outcome:
    /// Never reports clean Disconnected when Kill Switch removal failed; surfaces explicit warnings
    /// if either WFP removal or Windows network backup restoration failed.
    /// </summary>
    public static (EngineState FinalState, bool KillSwitchStillActive, string? Warning) EvaluateDisconnectOutcome(
        bool releaseKillSwitchRequested,
        bool killSwitchRemovalSucceeded,
        bool backupRestoreRequested,
        bool backupRestoreSucceeded)
    {
        var warnings = new List<string>();
        bool ksStillActive = releaseKillSwitchRequested && !killSwitchRemovalSucceeded;
        if (ksStillActive)
            warnings.Add("Native WFP Kill Switch could not be removed cleanly — traffic may still be locked. Click 'Release Kill Switch' to retry.");
        if (backupRestoreRequested && !backupRestoreSucceeded)
            warnings.Add("One or more Windows network settings failed read-back verification (network-backup.json was retained for retry).");

        var state = ksStillActive ? EngineState.ConnectionLost : EngineState.Disconnected;
        return (state, ksStillActive, warnings.Count > 0 ? string.Join(" ", warnings) : null);
    }

    /// <summary>
    /// Returns true if the node transmits traffic without transport encryption (security=none).
    /// </summary>
    public static bool IsUnencryptedNode(ServerNode node) => node.Protocol switch
    {
        ProxyProtocol.Vless => string.Equals(node.Security, "none", StringComparison.OrdinalIgnoreCase) &&
                               string.Equals(node.Encryption, "none", StringComparison.OrdinalIgnoreCase),
        ProxyProtocol.Trojan => string.Equals(node.Security, "none", StringComparison.OrdinalIgnoreCase),
        ProxyProtocol.Vmess => string.Equals(node.Security, "none", StringComparison.OrdinalIgnoreCase) &&
                               (string.Equals(node.Encryption, "none", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(node.Encryption, "zero", StringComparison.OrdinalIgnoreCase)),
        _ => false
    };

    /// <summary>
    /// Asynchronously cleans orphan XGate child processes &amp; stale routes off the UI thread,
    /// and inspects ALL firewall/backup leftovers from a previous crash:
    /// - If a Kill Switch rule remained active, keeps traffic LOCKED (fail-closed) and surfaces ConnectionLost.
    /// - If NO Kill Switch is active, automatically recovers orphaned IPv6/Strict firewall rules &amp; network backup
    ///   so a prior crash never silently breaks normal internet connectivity.
    /// </summary>
    public async Task<(bool AdoptedKillSwitch, string? RecoverySummary)> InitializeStartupAsync()
    {
        return await Task.Run(() =>
        {
            CleanupOrphanXGateProcesses();
            CleanupStaleRoutes();

            if (!WindowsNetworkCleaner.IsAdministrator())
                return (false, (string?)null);

            var locks = WindowsNetworkCleaner.InspectProtectionLocks();
            LastWfpStatus = locks.WfpStatus;
            if (locks.KillSwitchProtected && !IsConnected)
            {
                _killSwitchActive = true;
                Log("[KillSwitch] Detected complete persistent Kill Switch from a previous session — keeping traffic locked until you reconnect or click Release Kill Switch.");
                SetEngineState(EngineState.ConnectionLost, "Kill Switch Active (Previous Session — Tap orb to reconnect or Release Kill Switch)");
                return (true, (string?)null);
            }

            if ((locks.IsWfpPartial || locks.IsWfpUnknown) && !IsConnected)
            {
                // NEVER misreport a Partial or Unknown WFP state as Protected/Active!
                // Surface explicit recovery prompt so user can clean/rebuild cleanly.
                _killSwitchActive = true;
                var msg = locks.IsWfpPartial
                    ? "Incomplete/partial WFP Kill Switch filters detected (NOT fully protected — click Release Kill Switch or reconnect to rebuild)."
                    : $"Could not verify WFP Kill Switch state ({locks.WfpQueryError ?? "BFE query error"}). Click Release Kill Switch or check Diagnostics.";
                Log($"[KillSwitch] WARNING: {msg}");
                SetEngineState(EngineState.ConnectionLost, locks.IsWfpPartial ? "Partial Kill Switch (Unprotected — Click Release or Reconnect)" : "Kill Switch Status Unknown (BFE error)");
                return (true, msg);
            }

            if (!locks.FirewallQuerySucceeded && !IsConnected)
            {
                Log($"[Recovery] WARNING: Windows Firewall rule inspection failed ({locks.FirewallQueryError}). Could not verify legacy/IPv6/Strict leftover rules.");
                return (false, $"Firewall inspection error: {locks.FirewallQueryError}");
            }

            if (!IsConnected && (locks.Ipv6BlockActive || locks.StrictRulesActive || locks.HasPendingNetworkBackup))
            {
                var recovered = new List<string>();
                if (locks.Ipv6BlockActive)
                {
                    WindowsNetworkCleaner.RemoveIpv6LeakBlock();
                    recovered.Add("IPv6 block");
                }
                if (locks.StrictRulesActive)
                {
                    WindowsNetworkCleaner.RemoveStrictFirewallRules();
                    recovered.Add("Strict DNS/STUN rules");
                }
                if (locks.HasPendingNetworkBackup)
                {
                    bool restored = WindowsNetworkCleaner.RestoreNetworkBackup(Log);
                    recovered.Add(restored ? "Windows proxy/browser backup" : "Windows backup (partial — retained for retry)");
                }
                var summary = $"Recovered crash leftovers: {string.Join(", ", recovered)}.";
                Log("[Recovery] " + summary);
                return (false, summary);
            }

            return (false, (string?)null);
        }, CancellationToken.None);
    }

    private void SetEngineState(EngineState newState, string statusNote)
    {
        State = newState;
        StatusChanged?.Invoke(statusNote);
        EngineStateChanged?.Invoke(newState, statusNote);
    }

    public List<string> GetRecentLogs() => _logs.ToArray().TakeLast(120).ToList();

    public void Log(string msg)
    {
        _logs.Enqueue($"[{DateTime.Now:HH:mm:ss}] {msg}");
        while (_logs.Count > 180 && _logs.TryDequeue(out _)) { }
    }

    public void ForceCleanWindowsNetwork(bool clearEnvVars = false)
    {
        WindowsNetworkCleaner.ForceCleanNetwork(clearEnvVars: clearEnvVars, disableSmhnr: true, saveBackup: true, log: Log);
    }

    public async Task ConnectAsync(
        ServerNode node,
        VpnRouteMode routeMode,
        bool enforceCleanNetwork = true,
        IEnumerable<string>? extraAllowedHosts = null)
    {
        await _opLock.WaitAsync(CancellationToken.None);
        try
        {
            // Seamless server/mode switch: keep Kill Switch, IPv6 block, and Strict backup intact during switch when Kill Switch is enabled!
            var profile = ResolveSessionProfile(TurboFastMode, routeMode, BlockQuic, CustomTunMtu, CustomTcpBufferSize);
            bool switchingProtected = profile.EnforceFirewallAndKillSwitch && (IsConnected || _killSwitchActive) && routeMode != VpnRouteMode.BypassIran && KillSwitchEnabled;
            bool preserveStrictAcrossSwitch = switchingProtected && routeMode == VpnRouteMode.StrictAntiLeak;
            await ConnectCoreAsync(
                node,
                routeMode,
                enforceCleanNetwork && profile.EnforceCleanNetwork,
                keepWatchdogAlive: false,
                keepKillSwitchOnFailure: switchingProtected,
                preserveBackupOnTearDown: switchingProtected,
                preserveStrictLocksOnTearDown: preserveStrictAcrossSwitch,
                extraAllowedHosts: extraAllowedHosts);
            StartWatchdog(node, routeMode, extraAllowedHosts?.ToList());
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task ConnectCoreAsync(
        ServerNode node,
        VpnRouteMode routeMode,
        bool enforceCleanNetwork,
        bool keepWatchdogAlive,
        bool keepKillSwitchOnFailure,
        bool preserveBackupOnTearDown = false,
        bool preserveStrictLocksOnTearDown = false,
        IEnumerable<string>? extraAllowedHosts = null)
    {
        try
        {
            // Pre-resolve server IPs while existing tunnel/network is still alive (or via narrow XGate.exe-only DoH
            // bootstrap if reconnecting to a domain server under an active persistent WFP Kill Switch!)
            List<IPAddress> preResolvedIps;
            try
            {
                preResolvedIps = await ResolveAllIpv4Async(node.Host, allowWfpDoHBootstrap: _killSwitchActive, log: Log);
            }
            catch when (_activeAllowedServerIps.Count > 0 && keepWatchdogAlive)
            {
                // During watchdog reconnect under an active Kill Switch, reuse cached endpoint IPs if DoH unreachable
                preResolvedIps = [.. _activeAllowedServerIps];
            }

            var profile = ResolveSessionProfile(TurboFastMode, routeMode, BlockQuic, CustomTunMtu, CustomTcpBufferSize);
            bool isTurbo = !profile.EnforceFirewallAndKillSwitch;

            bool keepProtectionNow = !isTurbo && keepKillSwitchOnFailure && routeMode != VpnRouteMode.BypassIran;
            bool keepBackupNow = keepWatchdogAlive || preserveBackupOnTearDown;
            bool keepStrictNow = keepWatchdogAlive || preserveStrictLocksOnTearDown;

            DisconnectInternal(
                stopWatchdog: !keepWatchdogAlive,
                releaseKillSwitch: !keepProtectionNow,
                restoreBackup: !keepBackupNow,
                releaseStrictLocks: !keepStrictNow);

            Log($"[VPN] Connecting {node.Name} ({node.ProtocolBadge}) [{routeMode}{(isTurbo ? " · TURBO FAST" : "")}]...");
            SetEngineState(keepWatchdogAlive ? EngineState.Reconnecting : EngineState.Connecting, isTurbo ? $"⚡ Turbo connecting {node.Name}…" : $"Preparing {node.Name}…");

            // 1. Back up (incl. DefaultConnectionSettings + WinHttpSettings) & temporarily set WinINet Direct (skipped in Turbo Fast Mode)
            if (enforceCleanNetwork && profile.EnforceCleanNetwork)
            {
                StatusChanged?.Invoke("Backing up & cleaning system proxy…");
                WindowsNetworkCleaner.ForceCleanNetwork(clearEnvVars: false, disableSmhnr: true, saveBackup: true, log: Log);
                _didNetworkBackupThisSession = true;
            }

            // 2. Discover true active physical uplink via kernel GetBestRoute BEFORE altering OS routes
            var uplink = WindowsNetworkCleaner.GetBestPhysicalUplink(TunInterfaceName);
            ActivePhysicalAlias = uplink.Alias;

            var resolvedIps = preResolvedIps;
            var serverIp = resolvedIps[0].ToString();
            if (NetworkDoctor.IsIranSinkholeIp(resolvedIps[0]))
                throw new InvalidOperationException($"ISP DNS poisoned '{node.Host}' -> {serverIp}. Open Diagnostics or switch to a numeric IP node.");
            Log($"[Route] Physical uplink '{uplink.Alias}' (if={uplink.IfIndex}, ip={uplink.LocalIpv4}, gw={uplink.Gateway}) -> Server {serverIp} ({resolvedIps.Count} A-record(s))");

            // Collect resolved A-records for this active node only (never punch broad exceptions for unrelated nodes!)
            _activeAllowedServerIps = resolvedIps.Distinct().ToList();

            // 3. Build & validate Xray config pinned to exact resolvedServerIp (prevents CDN/DNS drift vs Kill Switch!)
            //    Store active-xray.json inside Admin-only no-user-read ProgramData\XGate\runtime\ so non-admin processes cannot read passwords!
            var activeXrayExe = CoreUpdater.ResolveActiveXrayExe(_assetDir);
            var activeTunExe = CoreUpdater.ResolveActiveTun2SocksExe(_assetDir);
            var cfgJson = XrayConfigBuilder.BuildJson(node, routeMode, XrayConfigBuilder.LocalSocksPort, uplink.Alias, resolvedServerIp: serverIp, blockQuic: profile.BlockQuic);
            var runtimeDir = WindowsNetworkCleaner.IsAdministrator()
                ? CoreUpdater.EnsureAdminOnlyDirectory(
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XGate", "runtime"))
                : _dataDir;
            var cfgPath = Path.Combine(runtimeDir, "active-xray.json");
            _activeConfigPath = cfgPath;
            await File.WriteAllTextAsync(cfgPath, cfgJson, CancellationToken.None);

            var geoDir = GeoDataManager.ResolveActiveGeoDir(_assetDir);
            if (!isTurbo)
            {
                var testPsi = new ProcessStartInfo(activeXrayExe, $"run -test -c \"{cfgPath}\"")
                {
                    WorkingDirectory = _assetDir,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                WindowsNetworkCleaner.StripProxyVars(testPsi.Environment);
                testPsi.Environment["XRAY_LOCATION_ASSET"] = geoDir;
                using var tp = Process.Start(testPsi)!;
                var err = await tp.StandardError.ReadToEndAsync(CancellationToken.None);
                await tp.WaitForExitAsync(CancellationToken.None);
                if (tp.ExitCode != 0)
                    throw new InvalidOperationException("Xray config validation failed: " + err.Trim());
            }

            // 4. Start Xray-core and actively wait until 127.0.0.1:20808 accepts TCP connections
            StatusChanged?.Invoke($"Starting Xray for {node.Name}…");
            var xPsi = new ProcessStartInfo(activeXrayExe, $"run -c \"{cfgPath}\"")
            {
                WorkingDirectory = _assetDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            WindowsNetworkCleaner.StripProxyVars(xPsi.Environment);
            xPsi.Environment["XRAY_LOCATION_ASSET"] = geoDir;

            var xrayErrors = new ConcurrentQueue<string>();
            _xrayProc = new Process { StartInfo = xPsi };
            _xrayProc.OutputDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) Log("[xray] " + e.Data); };
            _xrayProc.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    Log("[xray] " + e.Data);
                    xrayErrors.Enqueue(e.Data);
                    while (xrayErrors.Count > 5 && xrayErrors.TryDequeue(out string? _)) { }
                }
            };
            _xrayProc.Start();
            _xrayProc.BeginOutputReadLine();
            _xrayProc.BeginErrorReadLine();

            bool xrayReady = await WaitForLocalTcpAsync(XrayConfigBuilder.LocalSocksPort, _xrayProc, TimeSpan.FromSeconds(10));
            if (!xrayReady)
            {
                var detail = !xrayErrors.IsEmpty ? " Details: " + string.Join(" | ", xrayErrors.ToArray()) : "";
                var exitMsg = _xrayProc.HasExited ? $"exited with code {_xrayProc.ExitCode}" : "did not bind SOCKS5 port";
                throw new InvalidOperationException($"Xray-core failed to start ({exitMsg}).{detail}");
            }
            Log($"[xray] Listening on 127.0.0.1:{XrayConfigBuilder.LocalSocksPort} (bound outbound -> '{uplink.Alias}').");

            // 5. Start tun2socks v2.7+ Wintun adapter
            StatusChanged?.Invoke("Attaching Wintun adapter…");
            var tunArgs = $"--device tun://{TunInterfaceName} --proxy socks5://127.0.0.1:{XrayConfigBuilder.LocalSocksPort} --mtu {profile.Mtu} --tcp-sndbuf {profile.TcpBufferSize} --tcp-rcvbuf {profile.TcpBufferSize} --udp-timeout 120s --loglevel warn";
            var tPsi = new ProcessStartInfo(activeTunExe, tunArgs)
            {
                WorkingDirectory = _assetDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            WindowsNetworkCleaner.StripProxyVars(tPsi.Environment);

            var tunErrors = new ConcurrentQueue<string>();
            _tunProc = new Process { StartInfo = tPsi };
            _tunProc.OutputDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) Log("[tun] " + e.Data); };
            _tunProc.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    Log("[tun] " + e.Data);
                    tunErrors.Enqueue(e.Data);
                }
            };
            _tunProc.Start();
            _tunProc.BeginOutputReadLine();
            _tunProc.BeginErrorReadLine();

            // 6. Wait for Wintun interface XGate-VPN to come up
            int tunIfIdx = await WaitForTunInterfaceIndexAsync(_tunProc, TimeSpan.FromSeconds(7));
            if (tunIfIdx <= 0)
            {
                var detail = !tunErrors.IsEmpty ? " Details: " + string.Join(" | ", tunErrors.Take(2)) : "";
                throw new InvalidOperationException($"Wintun adapter '{TunInterfaceName}' did not initialize.{detail}");
            }

            // 7. Configure IP, DNS, metric=1, host /32 bypass, split default routes, IPv6 leak block & Kill Switch
            await Task.Delay(isTurbo ? 120 : 250, CancellationToken.None);
            var (ipRc, ipOut) = await RunCmdAsync("netsh.exe", $"interface ip set address name=\"{TunInterfaceName}\" static {TunLocalIp} {TunMask}");
            if (ipRc != 0 && !ipOut.Contains("already", StringComparison.OrdinalIgnoreCase))
            {
                await Task.Delay(450, CancellationToken.None);
                await RunCmdCheckedAsync("netsh.exe", $"interface ip set address name=\"{TunInterfaceName}\" static {TunLocalIp} {TunMask}");
            }
            await RunCmdAsync("netsh.exe", $"interface ip set dns name=\"{TunInterfaceName}\" static 1.1.1.1 validate=no");
            await RunCmdAsync("netsh.exe", $"interface ip add dns name=\"{TunInterfaceName}\" 8.8.8.8 index=2 validate=no");
            await RunCmdAsync("netsh.exe", $"interface ipv4 set interface \"{TunInterfaceName}\" metric=1");

            bool ipv6Ok = false;
            if (profile.EnforceFirewallAndKillSwitch)
            {
                // Block outbound global IPv6 in ALL standard/strict route modes (FAIL-CLOSED precondition!)
                ipv6Ok = WindowsNetworkCleaner.EnableIpv6LeakBlock(Log);
                _ipv6BlockArmedThisSession = ipv6Ok;
                EnforceProtectionPreconditions(ipv6LeakBlockArmed: ipv6Ok, killSwitchRequired: false, killSwitchArmed: false, strictRequired: false, strictArmed: false);
            }

            // Belt-and-suspenders /32 physical bypass route for the VPN server IP
            _bypassServerIp = serverIp;
            await RunCmdAsync("route.exe", $"delete {serverIp}");
            await RunRouteAddSafeAsync($"{serverIp} mask 255.255.255.255 {uplink.Gateway} metric 1 if {uplink.IfIndex}");

            await RunCmdAsync("route.exe", $"delete 0.0.0.0 mask 128.0.0.0 {TunGatewayIp}");
            await RunCmdAsync("route.exe", $"delete 128.0.0.0 mask 128.0.0.0 {TunGatewayIp}");
            await RunRouteAddSafeAsync($"0.0.0.0 mask 128.0.0.0 {TunGatewayIp} metric 1 if {tunIfIdx}");
            await RunRouteAddSafeAsync($"128.0.0.0 mask 128.0.0.0 {TunGatewayIp} metric 1 if {tunIfIdx}");

            bool needKillSwitch = profile.EnforceFirewallAndKillSwitch && routeMode != VpnRouteMode.BypassIran && KillSwitchEnabled;
            if (routeMode == VpnRouteMode.BypassIran)
            {
                StatusChanged?.Invoke("Applying direct Iran bypass routes…");
                var geoIpPath = Path.Combine(geoDir, "geoip.dat");
                IranRouteManager.InstallRoutes(geoIpPath, uplink.IfIndex, uplink.Gateway, serverIp, Log);
                if (_killSwitchActive) WindowsNetworkCleaner.RemoveKillSwitch(Log);
                _killSwitchActive = false;
            }
            else if (needKillSwitch)
            {
                // Global & Strict modes: arm & VERIFY native WFP Kill Switch (ONLY active xray.exe -> active server IP:port)
                bool allowUdp = node.Protocol == ProxyProtocol.Shadowsocks || !profile.BlockQuic;
                _killSwitchActive = WfpKillSwitch.Enable(
                    activeXrayExe,
                    resolvedIps[0],
                    node.Port,
                    allowUdpToServer: allowUdp,
                    tunLocalIpv4: TunLocalIp,
                    log: Log);
                EnforceProtectionPreconditions(
                    ipv6LeakBlockArmed: ipv6Ok,
                    killSwitchRequired: true,
                    killSwitchArmed: _killSwitchActive,
                    strictRequired: false,
                    strictArmed: false);
            }
            else
            {
                if (_killSwitchActive) WindowsNetworkCleaner.RemoveKillSwitch(Log);
                _killSwitchActive = false;
            }

            bool needStrict = profile.EnforceFirewallAndKillSwitch && routeMode == VpnRouteMode.StrictAntiLeak;
            if (needStrict)
            {
                bool strictOk = WindowsNetworkCleaner.EnableStrictPrivacyLocks(uplink.Alias, Log);
                if (strictOk) _strictLockedAlias = uplink.Alias;
                EnforceProtectionPreconditions(
                    ipv6LeakBlockArmed: ipv6Ok,
                    killSwitchRequired: needKillSwitch,
                    killSwitchArmed: _killSwitchActive,
                    strictRequired: true,
                    strictArmed: strictOk);
            }
            else if (!isTurbo)
            {
                await RunCmdAsync("ipconfig.exe", "/flushdns");
            }

            IsConnected = true;
            IsReconnecting = false;
            IsActiveSessionTurbo = isTurbo;
            ActiveNode = node;
            ActiveRouteMode = routeMode;
            _activeUplinkGateway = uplink.Gateway;
            ConnectedSinceUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            RxBytes = 0; TxBytes = 0; RxRateBps = 0; TxRateBps = 0;
            _prevRx = 0; _prevTx = 0; _prevSampleUtc = DateTime.UtcNow;

            if (!profile.BlockingExitProbe)
            {
                // Turbo Fast Mode: mark connected immediately (zero 5-second probe stall),
                // then asynchronously populate the Exit IP badge in the background if reachable.
                VerifiedExitIp = null;
                IsExitVerified = true;
                SetEngineState(EngineState.Connected, $"⚡ Turbo · {node.Name} · MTU {profile.Mtu}");
                Log($"[VPN] ⚡ Turbo Fast Connected! True TUN '{TunInterfaceName}' (if={tunIfIdx}, MTU {profile.Mtu}, {profile.TcpBufferSize} buf, QUIC ON, KillSwitch/Firewall/Cleanup bypassed).");
                var connectedSince = ConnectedSinceUnix;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var (bgOk, bgExitIp, _) = await ProbeLiveCleanTunnelAsync();
                        if (IsConnected && ConnectedSinceUnix == connectedSince && bgOk && !string.IsNullOrWhiteSpace(bgExitIp))
                        {
                            VerifiedExitIp = bgExitIp;
                            SetEngineState(EngineState.Connected, $"⚡ Turbo · {node.Name} · Exit {bgExitIp}");
                        }
                    }
                    catch { }
                }, CancellationToken.None);
                return;
            }

            // 8. Verify live traffic passes through the new OS-level True VPN tunnel (strict TLS, no proxy!)
            StatusChanged?.Invoke("Verifying tunnel exit IP…");
            var (ok, exitIp, geminiStatus) = await ProbeLiveCleanTunnelAsync();
            VerifiedExitIp = exitIp;
            IsExitVerified = ok;

            if (ok)
            {
                var exitSuffix = !string.IsNullOrWhiteSpace(exitIp) ? $"Exit {exitIp}" : "Verified 204";
                SetEngineState(EngineState.Connected, $"Connected · {node.Name} · {exitSuffix}");
                Log($"[VPN] Connected & Verified! True TUN '{TunInterfaceName}' (if={tunIfIdx}, MTU {profile.Mtu}, IPv6-Block ON, KillSwitch={(_killSwitchActive ? "ON" : "OFF")}, Geo={(routeMode == VpnRouteMode.BypassIran ? GeoDataManager.GetActiveGeoSummary(_assetDir) : "Global")}) -> Exit IP: {exitIp ?? "Verified 204"} | Gemini: {geminiStatus}");
            }
            else
            {
                SetEngineState(EngineState.ConnectedUnverified, $"Tunnel Unverified · {node.Name} (probe failed)");
                Log($"[Warning] Wintun routes are active (if={tunIfIdx}), but node '{node.Name}' did NOT pass live connectivity verification within 5s. Showing Tunnel Unverified — open Diagnostics.");
            }
        }
        catch (Exception ex)
        {
            Log($"[Error] Connect failed: {ex.Message}");
            bool keepLockedOnErr = keepKillSwitchOnFailure && _killSwitchActive;
            DisconnectInternal(
                stopWatchdog: !keepWatchdogAlive,
                releaseKillSwitch: !keepLockedOnErr,
                restoreBackup: !keepWatchdogAlive && !keepLockedOnErr,
                releaseStrictLocks: !keepWatchdogAlive && !keepLockedOnErr);
            if (!keepWatchdogAlive)
            {
                var (failState, failNote) = EvaluateConnectFailureState(keepLockedOnErr);
                SetEngineState(failState, failNote);
            }
            throw;
        }
    }

    public async Task<bool> DisconnectAsync()
    {
        await _opLock.WaitAsync(CancellationToken.None);
        try
        {
            var (finalState, ksStillActive, warning) = DisconnectInternal(stopWatchdog: true, releaseKillSwitch: true, restoreBackup: true);
            LastDisconnectWarning = warning;
            if (ksStillActive)
            {
                SetEngineState(EngineState.ConnectionLost, "Kill Switch Removal Failed — Click Release Kill Switch to Retry");
                return false;
            }
            SetEngineState(finalState, "Disconnected");
            return string.IsNullOrWhiteSpace(warning);
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>
    /// Pure, deterministic retry runner used by the watchdog (unit-tested directly to guarantee
    /// all maxAttempts execute cleanly without self-cancelling on failed attempts).
    /// </summary>
    public static async Task<bool> RunReconnectAttemptsAsync(
        Func<int, CancellationToken, Task<bool>> attemptAsync,
        int maxAttempts,
        Func<int, TimeSpan> backoff,
        Action<int>? onAttemptStarting = null,
        CancellationToken ct = default)
    {
        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            if (ct.IsCancellationRequested) return false;
            onAttemptStarting?.Invoke(attempt);
            var delay = backoff(attempt);
            if (delay > TimeSpan.Zero)
                await Task.Delay(delay, ct);
            if (ct.IsCancellationRequested) return false;

            if (await attemptAsync(attempt, ct))
                return true;
        }
        return false;
    }

    private void StartWatchdog(ServerNode node, VpnRouteMode routeMode, List<string>? extraAllowedHosts = null)
    {
        StopWatchdog();
        _watchdogCts = new CancellationTokenSource();
        var ct = _watchdogCts.Token;
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested && !_disposing)
            {
                try
                {
                    await Task.Delay(IsActiveSessionTurbo ? 5000 : 2500, ct);
                    if (ct.IsCancellationRequested || !IsConnected) break;

                    string? reason = null;
                    if (_xrayProc == null || _xrayProc.HasExited)
                        reason = $"xray exited ({_xrayProc?.ExitCode})";
                    else if (_tunProc == null || _tunProc.HasExited)
                        reason = $"tun2socks exited ({_tunProc?.ExitCode})";
                    else
                    {
                        try
                        {
                            var cur = WindowsNetworkCleaner.GetBestPhysicalUplink(TunInterfaceName);
                            if (!string.Equals(cur.Alias, ActivePhysicalAlias, StringComparison.OrdinalIgnoreCase) ||
                                !string.Equals(cur.Gateway, _activeUplinkGateway, StringComparison.OrdinalIgnoreCase))
                            {
                                reason = $"uplink changed ({ActivePhysicalAlias}/{_activeUplinkGateway} -> {cur.Alias}/{cur.Gateway})";
                            }
                        }
                        catch { /* transient interface flap during sleep/wake */ }
                    }

                    if (reason == null) continue;

                    IsReconnecting = true;
                    bool recovered = await RunReconnectAttemptsAsync(
                        attemptAsync: async (attempt, token) =>
                        {
                            ReconnectCount++;
                            await _opLock.WaitAsync(token);
                            try
                            {
                                // keepWatchdogAlive: true prevents self-cancellation of THIS watchdog loop!
                                // keepKillSwitchOnFailure: true prevents leaks between failed attempts!
                                await ConnectCoreAsync(
                                    node,
                                    routeMode,
                                    enforceCleanNetwork: false,
                                    keepWatchdogAlive: true,
                                    keepKillSwitchOnFailure: _killSwitchActive,
                                    extraAllowedHosts: extraAllowedHosts);
                                return true;
                            }
                            catch (Exception ex)
                            {
                                Log($"[Watchdog] Recovery attempt {attempt}/5 failed: {ex.Message}");
                                return false;
                            }
                            finally
                            {
                                _opLock.Release();
                            }
                        },
                        maxAttempts: 5,
                        backoff: attempt => TimeSpan.FromSeconds(attempt switch { 1 => 2, 2 => 4, 3 => 8, _ => 12 }),
                        onAttemptStarting: attempt =>
                        {
                            int waitSec = attempt switch { 1 => 2, 2 => 4, 3 => 8, _ => 12 };
                            Log($"[Watchdog] {reason} — auto-recovering in {waitSec}s (attempt {attempt}/5)...");
                            SetEngineState(EngineState.Reconnecting, $"Reconnecting ({attempt}/5)…");
                        },
                        ct: ct);

                    if (recovered)
                    {
                        Log($"[Watchdog] Tunnel recovered cleanly for '{node.Name}'.");
                        continue; // Keep monitoring in this same watchdog loop!
                    }

                    if (ct.IsCancellationRequested) break;

                    // All 5 attempts failed: tear down dead tunnel, KEEP Kill Switch & Strict locks armed if active so nothing leaks!
                    await _opLock.WaitAsync(CancellationToken.None);
                    try
                    {
                        DisconnectInternal(
                            stopWatchdog: false,
                            releaseKillSwitch: false,
                            restoreBackup: !_killSwitchActive,
                            releaseStrictLocks: !_killSwitchActive);
                    }
                    finally
                    {
                        _opLock.Release();
                    }

                    var lostMsg = _killSwitchActive
                        ? "Connection Lost · Kill Switch Active (Click Disconnect to release)"
                        : "Connection Lost (Retry Manually)";
                    Log($"[Watchdog] Stopped auto-reconnect after 5 attempts ({reason}). KillSwitch={(_killSwitchActive ? "LOCKED" : "OFF")}");
                    SetEngineState(EngineState.ConnectionLost, lostMsg);
                    break;
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    Log($"[Watchdog] Unexpected error: {ex.Message}");
                }
            }
        }, ct);
    }

    private void StopWatchdog()
    {
        var cts = _watchdogCts;
        _watchdogCts = null;
        if (cts != null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    private (EngineState FinalState, bool KillSwitchStillActive, string? Warning) DisconnectInternal(
        bool stopWatchdog = true,
        bool releaseKillSwitch = true,
        bool restoreBackup = true,
        bool releaseStrictLocks = true)
    {
        if (stopWatchdog)
            StopWatchdog();

        CleanupStaleRoutes();

        bool fastTurboDisconnect = IsActiveSessionTurbo && !_killSwitchActive && !_ipv6BlockArmedThisSession && string.IsNullOrWhiteSpace(_strictLockedAlias) && !_didNetworkBackupThisSession;

        // Only disable Strict privacy locks (which also restores network-backup.json) when explicitly
        // releasing Strict mode / disconnecting — NEVER during watchdog reconnect or Strict server switch!
        bool strictRestoredBackup = false;
        if (releaseStrictLocks && !fastTurboDisconnect)
        {
            if (!string.IsNullOrWhiteSpace(_strictLockedAlias))
            {
                if (restoreBackup)
                {
                    WindowsNetworkCleaner.DisableStrictPrivacyLocks(_strictLockedAlias, restoreBrowserPolicies: true, log: Log);
                    strictRestoredBackup = !File.Exists(WindowsNetworkCleaner.BackupFilePath);
                }
                else
                {
                    WindowsNetworkCleaner.RemoveStrictFirewallRules();
                }
                _strictLockedAlias = null;
            }
            else if (WindowsNetworkCleaner.IsAdministrator())
            {
                WindowsNetworkCleaner.RemoveStrictFirewallRules();
            }
        }

        bool ksRemovalOk = true;
        if (releaseKillSwitch && !fastTurboDisconnect)
        {
            ksRemovalOk = !WindowsNetworkCleaner.IsAdministrator() || WindowsNetworkCleaner.RemoveKillSwitch(Log);
            WindowsNetworkCleaner.RemoveIpv6LeakBlock();
            _ipv6BlockArmedThisSession = false;
            _killSwitchActive = !ksRemovalOk;
            LastWfpStatus = ksRemovalOk ? WfpLockStatus.Inactive : WfpKillSwitch.QueryStatus().Status;
            if (!ksRemovalOk)
                Log("[KillSwitch] ERROR: Native WFP Kill Switch removal was NOT verified clean! Keeping locked state.");
        }

        if (!string.IsNullOrWhiteSpace(_bypassServerIp))
        {
            RunCmdSync("route.exe", $"delete {_bypassServerIp}");
            _bypassServerIp = null;
        }

        KillProcess(ref _tunProc);
        KillProcess(ref _xrayProc);
        ShredActiveConfigFile();

        bool backupRestoreOk = true;
        if (restoreBackup && !strictRestoredBackup && !fastTurboDisconnect)
        {
            backupRestoreOk = WindowsNetworkCleaner.RestoreNetworkBackup(Log);
            if (backupRestoreOk) _didNetworkBackupThisSession = false;
        }

        if (IsConnected)
        {
            if (!fastTurboDisconnect)
                RunCmdSync("ipconfig.exe", "/flushdns");
            Log(fastTurboDisconnect
                ? "[VPN] ⚡ Turbo disconnected cleanly."
                : ksRemovalOk && backupRestoreOk
                    ? "[VPN] Disconnected and OS routes/settings verified restored."
                    : "[VPN] Tunnel closed, but cleanup reported warnings — check Logs.");
        }

        IsConnected = false;
        IsReconnecting = false;
        IsExitVerified = false;
        IsActiveSessionTurbo = false;
        ActiveNode = null;
        VerifiedExitIp = null;
        _activeUplinkGateway = null;
        ConnectedSinceUnix = 0;
        RxRateBps = 0;
        TxRateBps = 0;

        return EvaluateDisconnectOutcome(releaseKillSwitch && !fastTurboDisconnect, ksRemovalOk, restoreBackup && !fastTurboDisconnect, backupRestoreOk);
    }

    public void SampleStats()
    {
        if (!IsConnected) return;
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Name, TunInterfaceName, StringComparison.OrdinalIgnoreCase));
            if (nic == null) return;
            var stats = nic.GetIPStatistics();
            long rx = stats.BytesReceived;
            long tx = stats.BytesSent;

            var now = DateTime.UtcNow;
            double secs = Math.Max(0.2, (now - _prevSampleUtc).TotalSeconds);
            if (_prevRx > 0 || _prevTx > 0)
            {
                RxRateBps = Math.Max(0, (long)((rx - _prevRx) / secs));
                TxRateBps = Math.Max(0, (long)((tx - _prevTx) / secs));
            }
            RxBytes = rx;
            TxBytes = tx;
            _prevRx = rx;
            _prevTx = tx;
            _prevSampleUtc = now;
        }
        catch { }
    }

    private static async Task<(bool Ok, string? ExitIp, string GeminiStatus)> ProbeLiveCleanTunnelAsync()
    {
        try
        {
            // Direct socket with UseProxy = false & strict OS TLS tests the REAL OS Wintun routing table!
            using var http = CoreHttp.CreateDirectClient(
                TimeSpan.FromSeconds(5),
                allowAutoRedirect: false,
                connectTimeout: TimeSpan.FromSeconds(4));

            string? exitIp = null;
            bool ok = false;
            try
            {
                var ip = (await http.GetStringAsync("https://api.ipify.org")).Trim();
                if (IPAddress.TryParse(ip, out _)) { exitIp = ip; ok = true; }
            }
            catch { }

            if (!ok)
            {
                using var resp = await http.GetAsync("https://www.gstatic.com/generate_204");
                ok = (int)resp.StatusCode is >= 200 and < 400;
            }

            string gem = "Not tested";
            if (ok)
            {
                try
                {
                    using var gr = await http.GetAsync("https://gemini.google.com/app", HttpCompletionOption.ResponseHeadersRead);
                    int code = (int)gr.StatusCode;
                    string loc = gr.Headers.Location?.ToString() ?? "";
                    gem = code is 200 or 204 ? "OK" :
                          (loc.Contains("faq", StringComparison.OrdinalIgnoreCase) || loc.Contains("unsupported", StringComparison.OrdinalIgnoreCase))
                              ? "Region-blocked (switch server)"
                              : $"HTTP {code}";
                }
                catch { gem = "Unreachable (open Diagnostics)"; }
            }
            return (ok, exitIp, gem);
        }
        catch
        {
            return (false, null, "Unreachable");
        }
    }

    private void CleanupOrphanXGateProcesses()
    {
        foreach (var procName in new[] { "tun2socks", "xray" })
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    try
                    {
                        var path = p.MainModule?.FileName;
                        if (!string.IsNullOrWhiteSpace(path) &&
                            (path.StartsWith(_assetDir, StringComparison.OrdinalIgnoreCase) ||
                             path.StartsWith(CoreUpdater.LocalCoreDir, StringComparison.OrdinalIgnoreCase)))
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(1500);
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }
        }
    }

    private void CleanupStaleRoutes()
    {
        IranRouteManager.RemoveRoutes(Log);
        RunCmdSync("route.exe", $"delete 0.0.0.0 mask 128.0.0.0 {TunGatewayIp}");
        RunCmdSync("route.exe", $"delete 128.0.0.0 mask 128.0.0.0 {TunGatewayIp}");
    }

    private void ShredActiveConfigFile()
    {
        var path = _activeConfigPath;
        _activeConfigPath = null;
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            if (File.Exists(path))
            {
                var len = new FileInfo(path).Length;
                if (len > 0 && len < 1_048_576)
                    File.WriteAllBytes(path, new byte[len]);
                File.Delete(path);
            }
        }
        catch { }
    }

    private static async Task<List<IPAddress>> ResolveAllIpv4Async(
        string host,
        bool allowWfpDoHBootstrap = false,
        Action<string>? log = null)
    {
        if (IPAddress.TryParse(host, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            return [ip];

        try
        {
            var addrs = await Dns.GetHostAddressesAsync(host);
            var v4s = addrs.Where(a => a.AddressFamily == AddressFamily.InterNetwork).Distinct().ToList();
            if (v4s.Count > 0) return v4s;
        }
        catch when (allowWfpDoHBootstrap && WindowsNetworkCleaner.IsAdministrator())
        {
            // Persistent WFP Kill Switch may block external DNS resolvers (e.g., 1.1.1.1:53).
            // Fall through to narrow XGate.exe-only encrypted DoH bootstrap without unlocking traffic!
        }

        if (allowWfpDoHBootstrap && WindowsNetworkCleaner.IsAdministrator())
        {
            var selfExe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(selfExe) && WfpKillSwitch.EnableBootstrapDoH(selfExe, log))
            {
                try
                {
                    var dohIps = await ResolveIpv4ViaBootstrapDoHAsync(host);
                    if (dohIps.Count > 0)
                    {
                        log?.Invoke($"[DNS] Resolved '{host}' via XGate-only DoH bootstrap under active Kill Switch -> {dohIps[0]}");
                        return dohIps;
                    }
                }
                finally
                {
                    if (!WfpKillSwitch.RemoveBootstrapDoH(log))
                        log?.Invoke("[WFP] WARNING: Temporary DoH bootstrap filter removal could not be verified clean.");
                }
            }
        }

        throw new InvalidOperationException($"Could not resolve IPv4 for '{host}'.");
    }

    /// <summary>
    /// Resolves IPv4 A records over strict-TLS encrypted DNS-over-HTTPS JSON APIs:
    /// - Cloudflare: https://1.1.1.1/dns-query?name=...&amp;type=A (Accept: application/dns-json)
    /// - Google:     https://8.8.8.8/resolve?name=...&amp;type=A   (Google's documented JSON API path)
    /// </summary>
    public static async Task<List<IPAddress>> ResolveIpv4ViaBootstrapDoHAsync(string host, string[]? endpointsOverride = null)
    {
        using var http = CoreHttp.CreateDirectClient(TimeSpan.FromSeconds(6), allowAutoRedirect: false, connectTimeout: TimeSpan.FromSeconds(4));
        var encoded = Uri.EscapeDataString(host.Trim());
        var endpoints = endpointsOverride ??
        [
            $"https://1.1.1.1/dns-query?name={encoded}&type=A",
            $"https://8.8.8.8/resolve?name={encoded}&type=A"
        ];
        foreach (var endpoint in endpoints)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, endpoint);
                req.Headers.TryAddWithoutValidation("Accept", "application/dns-json");
                using var resp = await http.SendAsync(req);
                if (!resp.IsSuccessStatusCode) continue;
                var json = await resp.Content.ReadAsStringAsync();
                using var doc = System.Text.Json.JsonDocument.Parse(json);
                if (!doc.RootElement.TryGetProperty("Answer", out var answers) || answers.ValueKind != System.Text.Json.JsonValueKind.Array)
                    continue;
                var list = new List<IPAddress>();
                foreach (var ans in answers.EnumerateArray())
                {
                    if (ans.TryGetProperty("type", out var t) && t.GetInt32() == 1 &&
                        ans.TryGetProperty("data", out var d) &&
                        IPAddress.TryParse(d.GetString(), out var ip) &&
                        ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        list.Add(ip);
                    }
                }
                if (list.Count > 0) return list.Distinct().ToList();
            }
            catch { }
        }
        return [];
    }

    private static async Task<bool> WaitForLocalTcpAsync(int port, Process proc, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (proc.HasExited) return false;
            try
            {
                using var cli = new TcpClient();
                using var cts = new CancellationTokenSource(250);
                await cli.ConnectAsync(IPAddress.Loopback, port, cts.Token);
                return true;
            }
            catch
            {
                await Task.Delay(100);
            }
        }
        return false;
    }

    private static async Task<int> WaitForTunInterfaceIndexAsync(Process tunProc, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (tunProc.HasExited) return -1;
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Name, TunInterfaceName, StringComparison.OrdinalIgnoreCase));
            if (nic != null)
            {
                try { return nic.GetIPProperties().GetIPv4Properties().Index; } catch { }
            }
            await Task.Delay(200);
        }
        return -1;
    }

    private static void KillProcess(ref Process? p)
    {
        if (p == null) return;
        try
        {
            if (!p.HasExited)
            {
                p.Kill(entireProcessTree: true);
                p.WaitForExit(2500);
            }
        }
        catch { }
        p.Dispose();
        p = null;
    }

    private async Task RunRouteAddSafeAsync(string routeArgs)
    {
        var (code, output) = await RunCmdAsync("route.exe", $"add {routeArgs}");
        if (code != 0 && !output.Contains("already exists", StringComparison.OrdinalIgnoreCase))
        {
            Log($"[Error] route.exe add {routeArgs} -> rc={code}: {output}");
            throw new InvalidOperationException($"OS route command failed (route add {routeArgs}): {output}");
        }
    }

    private async Task RunCmdCheckedAsync(string exe, string args)
    {
        var (code, output) = await RunCmdAsync(exe, args);
        if (code != 0)
        {
            Log($"[Error] {exe} {args} -> rc={code}: {output}");
            throw new InvalidOperationException($"OS network command failed ({exe} {args}): {output}");
        }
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
        var oTask = p.StandardOutput.ReadToEndAsync();
        var eTask = p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        var combined = ((await oTask) + " " + (await eTask)).Trim();
        return (p.ExitCode, combined);
    }

    private static void RunCmdSync(string exe, string args)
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
            p.WaitForExit(3000);
        }
        catch { }
    }

    public void Dispose()
    {
        _disposing = true;
        DisconnectInternal();
    }
}
