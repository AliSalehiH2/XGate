using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using XGate.Core;
using WinForms = System.Windows.Forms;

namespace XGate.App;

public sealed class ExtraSubViewModel
{
    public string Url { get; init; } = "";
    public int NodeCount { get; init; }
    public string DisplayText => $"{Url}  ({NodeCount} nodes)";
}

public sealed class DiagnosticItemViewModel
{
    private static SolidColorBrush Freeze(byte a, byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(System.Windows.Media.Color.FromArgb(a, r, g, b));
        br.Freeze();
        return br;
    }
    private static readonly SolidColorBrush BgPass = Freeze(36, 16, 185, 129);
    private static readonly SolidColorBrush FgPass = Freeze(255, 110, 231, 183);
    private static readonly SolidColorBrush BrPass = Freeze(40, 16, 185, 129);
    private static readonly SolidColorBrush BgWarn = Freeze(40, 245, 158, 11);
    private static readonly SolidColorBrush FgWarn = Freeze(255, 252, 211, 77);
    private static readonly SolidColorBrush BrWarn = Freeze(72, 245, 158, 11);
    private static readonly SolidColorBrush BgFail = Freeze(44, 239, 68, 68);
    private static readonly SolidColorBrush FgFail = Freeze(255, 252, 165, 165);
    private static readonly SolidColorBrush BrFail = Freeze(88, 239, 68, 68);

    public DiagnosticItem Item { get; init; } = new();
    public string Id => Item.Id;
    public string Title => Item.Title;
    public string Detail => Item.Detail;
    public string BadgeText => Item.BadgeText;
    public string FixLabel => Item.FixLabel;
    public Visibility FixVisibility => Item.CanFix && Item.FixAsync != null &&
        (Item.Severity != DiagnosticSeverity.Pass || Item.Id is "quic" or "webrtc" or "dnsleak" or "cores")
        ? Visibility.Visible : Visibility.Collapsed;

    public System.Windows.Media.Brush BadgeBg => Item.Severity switch
    {
        DiagnosticSeverity.Fail => BgFail,
        DiagnosticSeverity.Warn => BgWarn,
        _ => BgPass
    };
    public System.Windows.Media.Brush BadgeFg => Item.Severity switch
    {
        DiagnosticSeverity.Fail => FgFail,
        DiagnosticSeverity.Warn => FgWarn,
        _ => FgPass
    };
    public System.Windows.Media.Brush BorderBrush => Item.Severity switch
    {
        DiagnosticSeverity.Fail => BrFail,
        DiagnosticSeverity.Warn => BrWarn,
        _ => BrPass
    };
}

public sealed class ServerCardViewModel : INotifyPropertyChanged
{
    private static SolidColorBrush Freeze(byte a, byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(System.Windows.Media.Color.FromArgb(a, r, g, b));
        br.Freeze();
        return br;
    }
    private static readonly SolidColorBrush BrExtraBg = Freeze(40, 99, 102, 241);
    private static readonly SolidColorBrush BrLinkBg = Freeze(40, 245, 158, 11);
    private static readonly SolidColorBrush BrMainBg = Freeze(36, 16, 185, 129);
    private static readonly SolidColorBrush BrExtraFg = Freeze(255, 165, 180, 252);
    private static readonly SolidColorBrush BrLinkFg = Freeze(255, 252, 211, 77);
    private static readonly SolidColorBrush BrMainFg = Freeze(255, 110, 231, 183);
    private static readonly SolidColorBrush BrMuted = Freeze(255, 100, 106, 120);
    private static readonly SolidColorBrush BrRed = Freeze(255, 239, 68, 68);
    private static readonly SolidColorBrush BrGreen = Freeze(255, 56, 204, 146);
    private static readonly SolidColorBrush BrAmber = Freeze(255, 245, 158, 11);
    private static readonly SolidColorBrush BrCardSel = Freeze(255, 24, 34, 34);
    private static readonly SolidColorBrush BrCardIdle = Freeze(255, 15, 17, 23);
    private static readonly SolidColorBrush BrBorderSel = Freeze(72, 16, 168, 110);
    private static readonly SolidColorBrush BrBorderIdle = Freeze(22, 255, 255, 255);
    private static readonly SolidColorBrush BrClear = Freeze(0, 0, 0, 0);

    public ServerNode Node { get; init; } = new();
    public string SourceTag { get; init; } = "MAIN";
    public bool IsCustom { get; init; }

    public Visibility DeleteVisibility => IsCustom ? Visibility.Visible : Visibility.Collapsed;

    public System.Windows.Media.Brush SourceBg => SourceTag switch
    {
        "EXTRA" => BrExtraBg,
        "LINK" => BrLinkBg,
        _ => BrMainBg
    };

    public System.Windows.Media.Brush SourceFg => SourceTag switch
    {
        "EXTRA" => BrExtraFg,
        "LINK" => BrLinkFg,
        _ => BrMainFg
    };

    private bool _isSelected;
    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (_isSelected == value) return;
            _isSelected = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(CardBg));
            OnPropertyChanged(nameof(CardBorder));
            OnPropertyChanged(nameof(IndicatorBrush));
        }
    }

    public string EndpointLine => $"{Node.Host}:{Node.Port}";
    public string DetailLine => $"{Node.Host}:{Node.Port} · {Node.Network.ToUpperInvariant()} / {Node.Security.ToUpperInvariant()}";

    private bool _isTestingPing;
    public bool IsTestingPing
    {
        get => _isTestingPing;
        set
        {
            if (_isTestingPing == value) return;
            _isTestingPing = value;
            OnPropertyChanged(nameof(PingText));
            OnPropertyChanged(nameof(PingBrush));
        }
    }

    public string PingText => _isTestingPing
        ? "…"
        : Node.LatencyMs switch
        {
            null => "—",
            <= 0 => "Timeout",
            _ => $"{Node.LatencyMs} ms"
        };

    public System.Windows.Media.Brush PingBrush => _isTestingPing
        ? BrAmber
        : Node.LatencyMs switch
        {
            null => BrMuted,
            <= 0 => BrRed,
            <= 800 => BrGreen,
            <= 2000 => BrAmber,
            _ => BrRed
        };

    public System.Windows.Media.Brush CardBg => _isSelected ? BrCardSel : BrCardIdle;
    public System.Windows.Media.Brush CardBorder => _isSelected ? BrBorderSel : BrBorderIdle;
    public System.Windows.Media.Brush IndicatorBrush => _isSelected ? BrGreen : BrClear;

    public void NotifyPingChanged()
    {
        OnPropertyChanged(nameof(PingText));
        OnPropertyChanged(nameof(PingBrush));
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? n = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(n));
}

public partial class MainWindow : Window
{
    private readonly TrueVpnEngine _engine = new();
    private readonly DispatcherTimer _pollTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Queue<double> _sparkSamples = new(Enumerable.Repeat(0.0, 48));

    private AppState _state = new();
    private List<ServerCardViewModel> _cards = [];
    private WinForms.NotifyIcon? _trayIcon;
    private MiniWidgetWindow? _miniWidget;
    private bool _miniModeActive;
    private bool _suppressCompactComboChange;
    private bool _reallyExiting;
    private bool _isConnecting;
    private bool _isDisconnecting;
    private bool _pulseRunning;
    private bool _connectingAnimRunning;
    private bool _connectedHaloRunning;
    private bool _compactHaloRunning;
    private bool _compactConnectAnimRunning;
    private bool _lastSparkZero;
    private bool _isAdmin;
    private WindowsUpdateManifest? _pendingUpdate;
    private bool _isUpdating;
    private int _cleaningInFlight;
    private int _tickCounter;
    private string _lastLogSnapshot = "";
    private DiagnosticReport? _lastDiagReport;
    private bool _diagBusy;

    public MainWindow()
    {
        InitializeComponent();
        NativeWindowHelper.ApplyDarkChrome(this);

        _isAdmin = WindowsNetworkCleaner.IsAdministrator();
        if (!_isAdmin)
        {
            AdminStateText.Text = "Not Administrator";
            AdminDot.Fill = (System.Windows.Media.Brush)FindResource("StatusAmber");
            CleanNetStatusText.Text = "Run as Admin for True VPN";
        }
        else
        {
            CleanNetStatusText.Text = "Settings Preserved Until Connect";
        }

        AppDomain.CurrentDomain.ProcessExit += (_, _) => _engine.Dispose();

        InitTrayIcon();
        LoadSavedState();

        _pollTimer.Tick += (_, _) => PollStatsTick();
        _pollTimer.Start();
        _engine.StatusChanged += note => Dispatcher.BeginInvoke(() =>
        {
            HeaderStatusText.Text = note;
            if (_isConnecting || _isDisconnecting || _engine.IsReconnecting)
                HeroSubtitleText.Text = note;
        });
        _engine.EngineStateChanged += (state, note) => Dispatcher.BeginInvoke(() =>
        {
            if (_isConnecting || _isDisconnecting) return;
            switch (state)
            {
                case EngineState.Connected:
                    SetOrbVisualState("connected");
                    HeroTitleText.Text = _engine.IsActiveSessionTurbo ? "⚡ Turbo Connected" : "VPN Connected";
                    var exitSuffix = !string.IsNullOrWhiteSpace(_engine.VerifiedExitIp)
                        ? $"Exit {_engine.VerifiedExitIp}"
                        : (_engine.IsActiveSessionTurbo ? $"MTU {TrueVpnEngine.TurboTunMtu}" : "Verified 204");
                    HeroSubtitleText.Text = _engine.ActiveNode != null
                        ? $"{_engine.ActiveNode.Name} · {_engine.ActiveNode.ProtocolBadge} · {exitSuffix}"
                        : note;
                    HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusGreen");
                    HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("TextPrimary");
                    HeaderStatusText.Text = note;
                    break;
                case EngineState.ConnectedUnverified:
                    SetOrbVisualState("connected");
                    HeroTitleText.Text = "Tunnel Unverified";
                    HeroSubtitleText.Text = _engine.ActiveNode != null
                        ? $"{_engine.ActiveNode.Name} · Exit probe failed — check Diagnostics"
                        : note;
                    HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusAmber");
                    HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("StatusAmber");
                    HeaderStatusText.Text = note;
                    break;
                case EngineState.Reconnecting:
                    SetOrbVisualState("connecting");
                    HeroTitleText.Text = "Reconnecting...";
                    HeroSubtitleText.Text = note;
                    HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusAmber");
                    HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("TextPrimary");
                    HeaderStatusText.Text = note;
                    break;
                case EngineState.ConnectionLost:
                    SetOrbVisualState("idle");
                    HeroTitleText.Text = _engine.IsKillSwitchActive ? "Kill Switch Active" : "Connection Lost";
                    HeroSubtitleText.Text = note;
                    HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusRed");
                    HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("StatusRed");
                    HeaderStatusText.Text = note;
                    SyncKillSwitchBanner();
                    break;
                case EngineState.Disconnected:
                    SetOrbVisualState("idle");
                    HeroTitleText.Text = "Tap to Connect";
                    UpdateHeroIdleSubtitle();
                    HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("TextMuted");
                    HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("TextSecondary");
                    HeaderStatusText.Text = "Disconnected";
                    SyncKillSwitchBanner();
                    break;
            }
            if (state is EngineState.Connected or EngineState.ConnectedUnverified or EngineState.Reconnecting)
                SyncKillSwitchBanner();
            SyncCompactHeroVisuals();
        });
        Loaded += (_, _) =>
        {
            ApplyLayoutMode(_state.CompactMode, saveState: false);
            NavBtn_Click(NavHomeBtn, new RoutedEventArgs());
            RedrawSparkline();
            AppVersionText.Text = $"v{UpdateChecker.CurrentVersion}";
            CompactVersionText.Text = $"v{UpdateChecker.CurrentVersion}";
            RefreshCoreGeoBadge();
            if (!string.IsNullOrWhiteSpace(StateStore.LastLoadWarning))
            {
                _engine.Log("[Settings] " + StateStore.LastLoadWarning);
                DarkDialog.Show(
                    StateStore.LastLoadWarning,
                    "Saved Settings Backup Created",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
            _ = RunStartupRecoveryAsync();
            _ = AutoCheckUpdatesSilentlyAsync();
        };
    }

    private void SyncKillSwitchBanner()
    {
        bool show = _engine.IsKillSwitchActive && !_engine.IsConnected && !_engine.IsReconnecting && !_isConnecting && !_isDisconnecting;
        if (KillSwitchReleaseBox != null) KillSwitchReleaseBox.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        if (CompactKsReleaseBar != null) CompactKsReleaseBar.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        if (_state.CompactMode && !_miniModeActive)
        {
            Height = show ? 206 : 178;
        }
    }

    private void SyncCompactHeroVisuals(string? downStr = null, string? upStr = null)
    {
        var node = _engine.ActiveNode ?? GetSelectedNode();
        var nodeLabel = node != null ? node.Name : "No Server";
        string miniState = "idle";
        string miniStatus = "Disconnected";
        string miniTip = $"{nodeLabel} · Click to connect";
        var compactHaloSb = (Storyboard)FindResource("CompactConnectedHaloStoryboard");
        var compactConnSb = (Storyboard)FindResource("CompactConnectingHaloStoryboard");

        if (_isConnecting || _engine.IsReconnecting)
        {
            miniState = "connecting";
            miniStatus = _engine.IsReconnecting ? $"Reconnecting · {nodeLabel}" : $"Connecting · {nodeLabel}";
            miniTip = miniStatus;
        }
        else if (_isDisconnecting)
        {
            miniState = "disconnecting";
            miniStatus = "Disconnecting…";
            miniTip = miniStatus;
        }
        else if (_engine.IsConnected)
        {
            bool turbo = _engine.IsActiveSessionTurbo;
            bool verified = _engine.IsExitVerified || turbo;
            miniState = verified ? "connected" : "unverified";
            var speed = downStr != null && upStr != null ? $"↓ {downStr} · ↑ {upStr}" : $"↓ {FormatRate(_engine.RxRateBps)} · ↑ {FormatRate(_engine.TxRateBps)}";
            miniStatus = $"{(turbo ? "⚡ Turbo" : (verified ? "Connected" : "Unverified"))} · {nodeLabel}";
            miniTip = $"{miniStatus}\n{speed}\nClick to disconnect · Drag to move";
        }
        else if (_engine.IsKillSwitchActive)
        {
            miniState = "kslocked";
            miniStatus = "Kill Switch Active (Locked)";
            miniTip = "Kill Switch Active · Click to reconnect";
        }

        _miniWidget?.UpdateState(miniState, miniTip, miniStatus, _engine.IsConnected);

        if (CompactNodeNameText == null) return;
        CompactNodeNameText.Text = nodeLabel;

        if (_isConnecting || _engine.IsReconnecting)
        {
            CompactStatusBadgeText.Text = _engine.IsReconnecting ? "RECONNECTING" : "CONNECTING";
            CompactStatusBadgeText.Foreground = (System.Windows.Media.Brush)FindResource("StatusAmber");
            CompactStatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(40, 245, 158, 11));
            CompactHeroSubText.Text = "Establishing tunnel…";
            CompactPowerIcon.Stroke = (System.Windows.Media.Brush)FindResource("StatusAmber");
            CompactPowerHalo.Fill = new SolidColorBrush(System.Windows.Media.Color.FromArgb(42, 245, 158, 11));
            CompactHeroBg.Background = new LinearGradientBrush(
                System.Windows.Media.Color.FromRgb(22, 24, 34),
                System.Windows.Media.Color.FromRgb(15, 18, 28), 45);
            if (_compactHaloRunning) { compactHaloSb.Stop(this); _compactHaloRunning = false; }
            FadeElement(CompactShamsa, 0.72, 220);
            FadeElement(CompactAstrolabe, 0.64, 220);
            if (!_compactConnectAnimRunning) { compactConnSb.Begin(this, true); _compactConnectAnimRunning = true; }
        }
        else if (_isDisconnecting)
        {
            CompactStatusBadgeText.Text = "DISCONNECTING";
            CompactStatusBadgeText.Foreground = (System.Windows.Media.Brush)FindResource("StatusAmber");
            CompactHeroSubText.Text = "Closing tunnel…";
            if (_compactConnectAnimRunning) { compactConnSb.Stop(this); _compactConnectAnimRunning = false; }
            if (_compactHaloRunning) { compactHaloSb.Stop(this); _compactHaloRunning = false; }
            FadeElement(CompactShamsa, 0.0, 200);
            FadeElement(CompactAstrolabe, 0.0, 200);
        }
        else if (_engine.IsConnected)
        {
            bool turbo = _engine.IsActiveSessionTurbo;
            bool verified = _engine.IsExitVerified || turbo;
            CompactStatusBadgeText.Text = turbo ? "⚡ TURBO ON" : (verified ? "CONNECTED" : "UNVERIFIED");
            var accent = verified
                ? (System.Windows.Media.Brush)FindResource("StatusGreen")
                : (System.Windows.Media.Brush)FindResource("StatusAmber");
            CompactStatusBadgeText.Foreground = accent;
            CompactStatusBadge.Background = new SolidColorBrush(verified
                ? System.Windows.Media.Color.FromArgb(42, 16, 185, 129)
                : System.Windows.Media.Color.FromArgb(42, 245, 158, 11));

            var speed = downStr != null && upStr != null ? $"↓ {downStr} · ↑ {upStr}" : $"↓ {FormatRate(_engine.RxRateBps)} · ↑ {FormatRate(_engine.TxRateBps)}";
            CompactHeroSubText.Text = !string.IsNullOrWhiteSpace(_engine.VerifiedExitIp)
                ? $"{_engine.VerifiedExitIp} · {speed}"
                : speed;
            CompactPowerIcon.Stroke = new SolidColorBrush(System.Windows.Media.Color.FromRgb(56, 204, 146));
            CompactPowerHalo.Fill = new SolidColorBrush(System.Windows.Media.Color.FromArgb(34, 16, 185, 129));
            CompactHeroBg.Background = new LinearGradientBrush(
                System.Windows.Media.Color.FromRgb(13, 30, 26),
                System.Windows.Media.Color.FromRgb(12, 20, 26), 45);
            if (_compactConnectAnimRunning) { compactConnSb.Stop(this); _compactConnectAnimRunning = false; }
            FadeElement(CompactShamsa, 0.28, 420);
            FadeElement(CompactAstrolabe, 0.22, 420);
            if (!_compactHaloRunning) { compactHaloSb.Begin(this, true); _compactHaloRunning = true; }
        }
        else if (_engine.IsKillSwitchActive)
        {
            CompactStatusBadgeText.Text = "KS LOCKED";
            CompactStatusBadgeText.Foreground = (System.Windows.Media.Brush)FindResource("StatusRed");
            CompactStatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(45, 239, 68, 68));
            CompactHeroSubText.Text = "Tap power to reconnect";
            CompactPowerIcon.Stroke = (System.Windows.Media.Brush)FindResource("StatusRed");
            CompactPowerHalo.Fill = new SolidColorBrush(System.Windows.Media.Color.FromArgb(40, 239, 68, 68));
            CompactHeroBg.Background = new LinearGradientBrush(
                System.Windows.Media.Color.FromRgb(30, 16, 20),
                System.Windows.Media.Color.FromRgb(16, 14, 22), 45);
            if (_compactConnectAnimRunning) { compactConnSb.Stop(this); _compactConnectAnimRunning = false; }
            if (_compactHaloRunning) { compactHaloSb.Stop(this); _compactHaloRunning = false; }
            FadeElement(CompactShamsa, 0.0, 240);
            FadeElement(CompactAstrolabe, 0.0, 240);
        }
        else
        {
            CompactStatusBadgeText.Text = _state.TurboFastMode ? "OFF · ⚡TURBO" : "OFF";
            CompactStatusBadgeText.Foreground = _state.TurboFastMode
                ? (System.Windows.Media.Brush)FindResource("StatusAmber")
                : (System.Windows.Media.Brush)FindResource("TextMuted");
            CompactStatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(30, 37, 52));
            CompactHeroSubText.Text = node != null ? "Tap power to connect" : "Open Full Mode to add a subscription";
            CompactPowerIcon.Stroke = (System.Windows.Media.Brush)FindResource("TextPrimary");
            CompactPowerHalo.Fill = System.Windows.Media.Brushes.Transparent;
            CompactHeroBg.Background = new LinearGradientBrush(
                System.Windows.Media.Color.FromRgb(19, 25, 38),
                System.Windows.Media.Color.FromRgb(14, 19, 29), 45);
            if (_compactConnectAnimRunning) { compactConnSb.Stop(this); _compactConnectAnimRunning = false; }
            if (_compactHaloRunning) { compactHaloSb.Stop(this); _compactHaloRunning = false; }
            FadeElement(CompactShamsa, 0.0, 240);
            FadeElement(CompactAstrolabe, 0.0, 240);
        }
    }

    private async Task RunStartupRecoveryAsync()
    {
        try
        {
            var (_, recoverySummary) = await _engine.InitializeStartupAsync();
            await Dispatcher.InvokeAsync(() =>
            {
                SyncKillSwitchBanner();
                if (!string.IsNullOrWhiteSpace(recoverySummary) && !_engine.IsConnected && !_engine.IsKillSwitchActive)
                {
                    CleanNetStatusText.Text = "Recovered from prior shutdown";
                }
            });
        }
        catch { }
    }

    private void ViewModeBtn_Click(object sender, RoutedEventArgs e)
    {
        ApplyLayoutMode(!_state.CompactMode, saveState: true);
    }

    private void CenterWithinWorkArea(double targetWidth, double targetHeight)
    {
        var wa = SystemParameters.WorkArea;
        double w = Math.Min(targetWidth, Math.Max(MinWidth, wa.Width - 24));
        double h = Math.Min(targetHeight, Math.Max(MinHeight, wa.Height - 24));
        Width = w;
        Height = h;
        Left = wa.Left + Math.Max(0, (wa.Width - w) / 2.0);
        Top = wa.Top + Math.Max(0, (wa.Height - h) / 2.0);
    }

    private void EnterMiniModeBtn_Click(object sender, RoutedEventArgs e) => EnterMiniMode();

    private void EnterMiniMode()
    {
        if (_miniWidget == null)
        {
            _miniWidget = new MiniWidgetWindow(
                openCompact: () => ExitMiniMode(compact: true),
                openFull: () => ExitMiniMode(compact: false),
                toggleConnect: () => Dispatcher.BeginInvoke(() => HeroOrb_Click(this, new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left))),
                syncSub: () => Dispatcher.BeginInvoke(() => SyncSubBtn_Click(this, new RoutedEventArgs())),
                onHide: () => _miniModeActive = false);
        }
        _miniModeActive = true;
        SyncCompactHeroVisuals();
        Hide();
        _miniWidget.Show();
        _miniWidget.Activate();
    }

    private void ExitMiniMode(bool compact)
    {
        _miniModeActive = false;
        _miniWidget?.Hide();
        ApplyLayoutMode(compact, saveState: true);
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private void ApplyLayoutMode(bool compact, bool saveState)
    {
        _state.CompactMode = compact;
        if (saveState) StateStore.Save(_state);

        if (compact)
        {
            if (WindowState == WindowState.Maximized) WindowState = WindowState.Normal;
            FullWorkspaceRoot.Visibility = Visibility.Collapsed;
            WindscribeCompactRoot.Visibility = Visibility.Visible;
            MinWidth = 344;
            MinHeight = 172;
            bool ksShow = _engine.IsKillSwitchActive && !_engine.IsConnected && !_engine.IsReconnecting && !_isConnecting && !_isDisconnecting;
            CenterWithinWorkArea(368, ksShow ? 206 : 178);
            SyncCompactHeroVisuals();
        }
        else
        {
            WindscribeCompactRoot.Visibility = Visibility.Collapsed;
            FullWorkspaceRoot.Visibility = Visibility.Visible;
            MinWidth = 980;
            MinHeight = 650;
            CenterWithinWorkArea(1120, 740);
            RedrawSparkline();
        }
    }

    private async void CompactServerCombo_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_suppressCompactComboChange || !IsLoaded || _isConnecting || _isDisconnecting) return;
        if (CompactServerCombo.SelectedItem is not ServerCardViewModel vm) return;
        if (string.Equals(_state.SelectedNodeId, vm.Node.Id, StringComparison.Ordinal)) return;

        _state.SelectedNodeId = vm.Node.Id;
        StateStore.Save(_state);
        foreach (var c in _cards) c.IsSelected = c.Node.Id == vm.Node.Id;
        UpdateHeroIdleSubtitle();
        SyncCompactHeroVisuals();

        if (_engine.IsConnected && _engine.ActiveNode?.Id != vm.Node.Id)
            await ConnectNodeAsync(vm.Node);
    }

    private void MinimizeBtn_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void MaximizeBtn_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void CloseBtn_Click(object sender, RoutedEventArgs e) => Close();

    private void Window_StateChanged(object? sender, EventArgs e)
    {
        RootFrameGrid.Margin = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0);
    }

    private void InitTrayIcon()
    {
        System.Drawing.Icon trayIco = System.Drawing.SystemIcons.Shield;
        try
        {
            var streamInfo = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/xgate.ico"));
            if (streamInfo != null) trayIco = new System.Drawing.Icon(streamInfo.Stream);
        }
        catch { }

        var menu = new WinForms.ContextMenuStrip
        {
            BackColor = System.Drawing.Color.FromArgb(0x13, 0x15, 0x1B),
            ForeColor = System.Drawing.Color.FromArgb(0xEE, 0xEC, 0xE6),
            ShowImageMargin = false,
            Renderer = new WinForms.ToolStripProfessionalRenderer(new DarkTrayColorTable())
        };
        var openItem = menu.Items.Add("Open XGate", null, (_, _) => Dispatcher.Invoke(ShowFromTray));
        openItem.ForeColor = System.Drawing.Color.FromArgb(0xEE, 0xEC, 0xE6);
        var miniItem = menu.Items.Add("Floating Mini Widget", null, (_, _) => Dispatcher.Invoke(EnterMiniMode));
        miniItem.ForeColor = System.Drawing.Color.FromArgb(0xEE, 0xEC, 0xE6);
        var discItem = menu.Items.Add("Disconnect", null, (_, _) => Dispatcher.Invoke(async () => await DisconnectAsync()));
        discItem.ForeColor = System.Drawing.Color.FromArgb(0xEE, 0xEC, 0xE6);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        var exitItem = menu.Items.Add("Exit App", null, (_, _) =>
        {
            _reallyExiting = true;
            _miniWidget?.Close();
            _trayIcon!.Visible = false;
            _engine.Dispose();
            System.Windows.Application.Current.Shutdown();
        });
        exitItem.ForeColor = System.Drawing.Color.FromArgb(0xF8, 0x71, 0x71);

        _trayIcon = new WinForms.NotifyIcon
        {
            Text = "XGate True VPN",
            Icon = trayIco,
            Visible = true,
            ContextMenuStrip = menu
        };
        _trayIcon.DoubleClick += (_, _) => Dispatcher.Invoke(ShowFromTray);
    }

    private void ShowFromTray()
    {
        _miniModeActive = false;
        _miniWidget?.Hide();
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private void Window_Closing(object sender, CancelEventArgs e)
    {
        if (!_reallyExiting)
        {
            e.Cancel = true;
            Hide();
        }
        else
        {
            _miniWidget?.Close();
            _trayIcon?.Dispose();
            _engine.Dispose();
        }
    }

    private void LoadSavedState()
    {
        _state = StateStore.Load();
        _engine.KillSwitchEnabled = _state.KillSwitchEnabled;
        _engine.BlockQuic = _state.BlockQuic;
        _engine.TurboFastMode = _state.TurboFastMode;
        _engine.CustomTunMtu = _state.CustomTunMtu;
        _engine.CustomTcpBufferSize = _state.CustomTcpBufferSize;
        TurboModeToggle.IsChecked = _state.TurboFastMode;
        CompactTurboToggle.IsChecked = _state.TurboFastMode;
        KillSwitchToggle.IsChecked = _state.KillSwitchEnabled;
        CompactKillSwitchToggle.IsChecked = _state.KillSwitchEnabled;
        BlockQuicToggle.IsChecked = _state.BlockQuic;
        SubUrlBox.Text = _state.SubscriptionUrl;
        SyncRouteRadios(_state.RouteMode);
        SyncTurboToggleVisuals();
        UpdateRouteDetailText();
        UpdateUsageBanner();
        RebuildServerCards();
    }

    private void SyncRouteRadios(VpnRouteMode mode)
    {
        RouteBypassIranRadio.IsChecked = mode == VpnRouteMode.BypassIran;
        RouteStrictRadio.IsChecked = mode == VpnRouteMode.StrictAntiLeak;
        RouteGlobalRadio.IsChecked = mode == VpnRouteMode.GlobalTrueVpn;
        if (CompactBypassRadio != null) CompactBypassRadio.IsChecked = mode == VpnRouteMode.BypassIran;
        if (CompactStrictRadio != null) CompactStrictRadio.IsChecked = mode == VpnRouteMode.StrictAntiLeak;
        if (CompactGlobalRadio != null) CompactGlobalRadio.IsChecked = mode == VpnRouteMode.GlobalTrueVpn;
    }

    private void SyncTurboToggleVisuals()
    {
        bool turboActive = _state.TurboFastMode && _state.RouteMode != VpnRouteMode.StrictAntiLeak;
        if (KillSwitchRow != null) KillSwitchRow.Opacity = turboActive ? 0.45 : 1.0;
        if (BlockQuicRow != null) BlockQuicRow.Opacity = turboActive ? 0.45 : 1.0;
        if (CompactKillSwitchWrap != null) CompactKillSwitchWrap.Opacity = turboActive ? 0.45 : 1.0;
        if (CleanNetStatusText != null)
            CleanNetStatusText.Text = turboActive ? "⚡ Turbo Fast (KS/Cleanup Off)" : "Clean Network Enforced";
        SyncCompactHeroVisuals();
    }

    private async void TurboModeToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        await ApplyTurboModeToggleAsync(TurboModeToggle.IsChecked == true);
    }

    private async void CompactTurboToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        await ApplyTurboModeToggleAsync(CompactTurboToggle.IsChecked == true);
    }

    private async Task ApplyTurboModeToggleAsync(bool enabled)
    {
        if (_state.TurboFastMode == enabled)
        {
            if (TurboModeToggle.IsChecked != enabled) TurboModeToggle.IsChecked = enabled;
            if (CompactTurboToggle.IsChecked != enabled) CompactTurboToggle.IsChecked = enabled;
            return;
        }

        if (enabled)
        {
            var confirm = DarkDialog.Show(
                "Turbo Fast Mode prioritizes raw speed over leak protection.\n\n" +
                "When enabled:\n" +
                "• WFP Kill Switch & IPv6/firewall hardening are SKIPPED\n" +
                "• Proxy cleanup & blocking exit-IP verification are skipped\n" +
                "• MTU 1420, larger buffers, and QUIC/HTTP3 are enabled\n\n" +
                "Not recommended for sensitive or high-security use. Use with caution.",
                "Turbo Fast Mode — Caution",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                this,
                primaryText: "Enable Turbo",
                secondaryText: "Stay Protected");
            if (confirm != MessageBoxResult.Yes)
            {
                if (TurboModeToggle.IsChecked != false) TurboModeToggle.IsChecked = false;
                if (CompactTurboToggle.IsChecked != false) CompactTurboToggle.IsChecked = false;
                return;
            }
        }

        if (TurboModeToggle.IsChecked != enabled) TurboModeToggle.IsChecked = enabled;
        if (CompactTurboToggle.IsChecked != enabled) CompactTurboToggle.IsChecked = enabled;

        _state.TurboFastMode = enabled;
        _engine.TurboFastMode = enabled;
        if (enabled && _state.RouteMode == VpnRouteMode.StrictAntiLeak)
        {
            _state.RouteMode = VpnRouteMode.GlobalTrueVpn;
            SyncRouteRadios(_state.RouteMode);
        }
        StateStore.Save(_state);
        SyncTurboToggleVisuals();
        UpdateRouteDetailText();
        _engine.Log($"[Turbo] User toggled Turbo Fast Mode -> {(enabled ? "ON (Instant connect · MTU 1420 · 4MB · QUIC ON · KS/Firewall/Cleanup bypassed)" : "OFF (Standard fail-closed protection)")}.");

        if (_engine.IsConnected && _engine.ActiveNode != null && !_isConnecting && !_isDisconnecting)
        {
            await ConnectNodeAsync(_engine.ActiveNode);
        }
    }

    private async void KillSwitchToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        await ApplyKillSwitchToggleAsync(KillSwitchToggle.IsChecked == true);
    }

    private async void CompactKillSwitchToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        await ApplyKillSwitchToggleAsync(CompactKillSwitchToggle.IsChecked == true);
    }

    private async Task ApplyKillSwitchToggleAsync(bool enabled)
    {
        if (KillSwitchToggle.IsChecked != enabled) KillSwitchToggle.IsChecked = enabled;
        if (CompactKillSwitchToggle.IsChecked != enabled) CompactKillSwitchToggle.IsChecked = enabled;
        if (_state.KillSwitchEnabled == enabled) return;
        _state.KillSwitchEnabled = enabled;
        _engine.KillSwitchEnabled = enabled;
        StateStore.Save(_state);
        UpdateRouteDetailText();
        _engine.Log($"[KillSwitch] User toggled Native WFP Kill Switch -> {(enabled ? "ON (Fail-Closed)" : "OFF")}.");

        if (_engine.IsConnected && _engine.ActiveNode != null && _state.RouteMode != VpnRouteMode.BypassIran && !_isConnecting && !_isDisconnecting)
        {
            await ConnectNodeAsync(_engine.ActiveNode);
        }
    }

    private async void BlockQuicToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        await ApplyBlockQuicToggleAsync(BlockQuicToggle.IsChecked == true);
    }

    private async Task ApplyBlockQuicToggleAsync(bool block)
    {
        if (BlockQuicToggle.IsChecked != block) BlockQuicToggle.IsChecked = block;
        if (_state.BlockQuic == block) return;
        _state.BlockQuic = block;
        _engine.BlockQuic = block;
        StateStore.Save(_state);
        UpdateRouteDetailText();
        _engine.Log($"[Routing] User toggled Block QUIC (UDP:443) -> {(block ? "ON (HTTP/2 TCP)" : "OFF (Allow HTTP/3 UDP)")}.");

        if (_engine.IsConnected && _engine.ActiveNode != null && _state.RouteMode != VpnRouteMode.StrictAntiLeak && !_isConnecting && !_isDisconnecting)
        {
            await ConnectNodeAsync(_engine.ActiveNode);
        }
    }

    private void UpdateUsageBanner()
    {
        if (_state.Subscription == null)
        {
            SubUsageText.Text = "No subscription synced";
            return;
        }
        var sub = _state.Subscription;
        double usedGb = (sub.UploadBytes + sub.DownloadBytes) / 1_073_741_824.0;
        string quota = sub.TotalBytes > 0 ? $" / {sub.TotalBytes / 1_073_741_824.0:F0} GB" : "";
        string exp = "";
        if (sub.ExpireUnix > 0)
        {
            var days = (int)Math.Ceiling((DateTimeOffset.FromUnixTimeSeconds(sub.ExpireUnix) - DateTimeOffset.UtcNow).TotalDays);
            exp = days >= 0 ? $" · {days}d left" : " · Expired";
        }
        SubUsageText.Text = $"{usedGb:F1} GB{quota}{exp}";
    }

    private List<ServerNode> AllNodes()
    {
        return BuildMergedNodes().Select(x => x.Node).ToList();
    }

    private List<(ServerNode Node, string SourceTag, bool IsCustom)> BuildMergedNodes()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<(ServerNode Node, string SourceTag, bool IsCustom)>();

        if (_state.Subscription != null)
        {
            foreach (var n in _state.Subscription.Nodes)
            {
                if (seen.Add(n.Id)) list.Add((n, "MAIN", false));
            }
        }
        if (_state.ExtraSubscriptions != null)
        {
            foreach (var sub in _state.ExtraSubscriptions)
            {
                foreach (var n in sub.Nodes)
                {
                    if (seen.Add(n.Id)) list.Add((n, "EXTRA", false));
                }
            }
        }
        if (_state.CustomNodes != null)
        {
            foreach (var n in _state.CustomNodes)
            {
                if (seen.Add(n.Id)) list.Add((n, "LINK", true));
            }
        }
        return list;
    }

    private void RebuildServerCards()
    {
        var merged = BuildMergedNodes();
        if (string.IsNullOrWhiteSpace(_state.SelectedNodeId) && merged.Count > 0)
            _state.SelectedNodeId = merged[0].Node.Id;

        _cards = merged.Select(m => new ServerCardViewModel
        {
            Node = m.Node,
            SourceTag = m.SourceTag,
            IsCustom = m.IsCustom,
            IsSelected = m.Node.Id == _state.SelectedNodeId
        }).ToList();

        HomeServersList.ItemsSource = _cards;
        FullServersList.ItemsSource = _cards;
        if (CompactServerCombo != null)
        {
            _suppressCompactComboChange = true;
            try
            {
                CompactServerCombo.ItemsSource = _cards;
                CompactServerCombo.SelectedItem = _cards.FirstOrDefault(c => c.IsSelected);
            }
            finally
            {
                _suppressCompactComboChange = false;
            }
        }
        ExtraSubsList.ItemsSource = (_state.ExtraSubscriptions ?? [])
            .Select(s => new ExtraSubViewModel { Url = s.Url, NodeCount = s.Nodes.Count })
            .ToList();
        AllNodesHeaderLabel.Text = $"ALL AVAILABLE NODES ({_cards.Count})";
        UpdateHeroIdleSubtitle();
        SyncCompactHeroVisuals();
    }

    private ServerNode? GetSelectedNode()
    {
        var all = AllNodes();
        return all.FirstOrDefault(n => n.Id == _state.SelectedNodeId) ?? all.FirstOrDefault();
    }

    private void UpdateHeroIdleSubtitle()
    {
        if (_engine.IsConnected || _isConnecting) return;
        var sel = GetSelectedNode();
        HeroSubtitleText.Text = sel != null
            ? $"{sel.Name} · {sel.ProtocolBadge} ({sel.Host}:{sel.Port})"
            : "Paste your subscription link on the right to begin";
    }

    private void NavBtn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button b || b.Tag is not string tag) return;
        HomePage.Visibility = tag == "Home" ? Visibility.Visible : Visibility.Collapsed;
        ServersPage.Visibility = tag == "Servers" ? Visibility.Visible : Visibility.Collapsed;
        LogsPage.Visibility = tag == "Logs" ? Visibility.Visible : Visibility.Collapsed;

        var activeBg = new SolidColorBrush(System.Windows.Media.Color.FromRgb(22, 28, 30));
        var activeBorder = new SolidColorBrush(System.Windows.Media.Color.FromArgb(56, 16, 168, 110));
        var clearBg = System.Windows.Media.Brushes.Transparent;
        var clearBorder = System.Windows.Media.Brushes.Transparent;
        var primary = (System.Windows.Media.Brush)FindResource("TextPrimary");
        var secondary = (System.Windows.Media.Brush)FindResource("TextSecondary");

        void StyleNav(System.Windows.Controls.Button btn, bool active)
        {
            btn.Background = active ? activeBg : clearBg;
            btn.BorderBrush = active ? activeBorder : clearBorder;
            btn.Foreground = active ? primary : secondary;
        }
        StyleNav(NavHomeBtn, tag == "Home");
        StyleNav(NavServersBtn, tag == "Servers");
        StyleNav(NavLogsBtn, tag == "Logs");
    }

    private async void SyncSubBtn_Click(object sender, RoutedEventArgs e)
    {
        var url = SubUrlBox.Text.Trim();
        _state.ExtraSubscriptions ??= [];
        if (string.IsNullOrWhiteSpace(url) && _state.ExtraSubscriptions.Count == 0)
        {
            DarkDialog.Show("Paste your subscription URL first (or add an extra source in Servers & Import).", "Subscription Required", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        SyncSubBtn.IsEnabled = false;
        SyncSubBtn.Content = "Syncing...";
        if (CompactSyncBtn != null) { CompactSyncBtn.IsEnabled = false; CompactSyncBtn.Content = "…"; }
        var errors = new List<string>();
        try
        {
            if (!string.IsNullOrWhiteSpace(url))
            {
                try
                {
                    var info = await SubscriptionParser.FetchAndParseAsync(url);
                    _state.SubscriptionUrl = url;
                    _state.Subscription = info;
                }
                catch (Exception ex)
                {
                    errors.Add($"Main sub: {ex.Message}");
                }
            }

            for (int i = 0; i < _state.ExtraSubscriptions.Count; i++)
            {
                var exUrl = _state.ExtraSubscriptions[i].Url;
                try
                {
                    var exInfo = await SubscriptionParser.FetchAndParseAsync(exUrl);
                    _state.ExtraSubscriptions[i] = exInfo;
                }
                catch (Exception ex)
                {
                    errors.Add($"{exUrl}: {ex.Message}");
                }
            }

            var all = AllNodes();
            if (all.Count > 0 && (string.IsNullOrWhiteSpace(_state.SelectedNodeId) || all.All(n => n.Id != _state.SelectedNodeId)))
                _state.SelectedNodeId = all[0].Id;

            StateStore.Save(_state);
            UpdateUsageBanner();
            RebuildServerCards();

            if (errors.Count > 0)
            {
                DarkDialog.Show("Some sources failed to sync:\n\n" + string.Join("\n", errors), "Sync Warning", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else if (all.Count > 0 && all.Count <= 12)
            {
                await RunLatencyBenchmarkAsync();
            }
        }
        finally
        {
            SyncSubBtn.IsEnabled = true;
            SyncSubBtn.Content = "Sync";
            if (CompactSyncBtn != null) { CompactSyncBtn.IsEnabled = true; CompactSyncBtn.Content = "↻"; }
        }
    }

    private async void ImportSingleBtn_Click(object sender, RoutedEventArgs e)
    {
        var raw = ImportSingleBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(raw)) return;

        _state.ExtraSubscriptions ??= [];
        _state.CustomNodes ??= [];

        // Split lines to support pasting multiple subscription URLs or node URIs at once
        var lines = raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var urlLines = lines.Where(l => l.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || l.StartsWith("https://", StringComparison.OrdinalIgnoreCase)).ToList();

        if (urlLines.Count > 0)
        {
            ImportSingleBtn.IsEnabled = false;
            ImportSingleBtn.Content = "Adding...";
            int addedSubs = 0;
            int totalNodes = 0;
            var errs = new List<string>();
            try
            {
                foreach (var u in urlLines)
                {
                    try
                    {
                        var info = await SubscriptionParser.FetchAndParseAsync(u);
                        if (string.Equals(_state.SubscriptionUrl.Trim(), u.Trim(), StringComparison.OrdinalIgnoreCase))
                        {
                            _state.Subscription = info;
                        }
                        else
                        {
                            _state.ExtraSubscriptions.RemoveAll(s => string.Equals(s.Url.Trim(), u.Trim(), StringComparison.OrdinalIgnoreCase));
                            _state.ExtraSubscriptions.Add(info);
                        }
                        addedSubs++;
                        totalNodes += info.Nodes.Count;
                    }
                    catch (Exception ex)
                    {
                        errs.Add($"{u}: {ex.Message}");
                    }
                }
                StateStore.Save(_state);
                ImportSingleBox.Clear();
                RebuildServerCards();
                if (errs.Count > 0)
                    DarkDialog.Show($"Added {addedSubs} subscription(s) ({totalNodes} nodes).\n\nErrors:\n" + string.Join("\n", errs), "Partial Import", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            finally
            {
                ImportSingleBtn.IsEnabled = true;
                ImportSingleBtn.Content = "+ Add";
            }
            return;
        }

        // Otherwise parse as single, multi-line, or base64-encoded node URI(s)
        var parsed = SubscriptionParser.ParseSubscriptionText(raw);
        if (parsed.Count == 0)
        {
            DarkDialog.Show("Unsupported or malformed input. Paste an http(s):// subscription URL OR vless://, ss://, trojan://, or vmess:// link(s).", "Import Error", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        foreach (var node in parsed)
        {
            _state.CustomNodes.RemoveAll(n => n.Id == node.Id);
            _state.CustomNodes.Add(node);
        }
        _state.SelectedNodeId = parsed[0].Id;
        StateStore.Save(_state);
        ImportSingleBox.Clear();
        RebuildServerCards();
    }

    private void RemoveExtraSubBtn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string url) return;
        _state.ExtraSubscriptions?.RemoveAll(s => string.Equals(s.Url, url, StringComparison.OrdinalIgnoreCase));
        StateStore.Save(_state);
        RebuildServerCards();
    }

    private void RemoveCustomNodeBtn_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string id) return;
        _state.CustomNodes?.RemoveAll(n => n.Id == id);
        if (_state.SelectedNodeId == id) _state.SelectedNodeId = AllNodes().FirstOrDefault()?.Id;
        StateStore.Save(_state);
        RebuildServerCards();
    }

    private async void ServerCard_Click(object sender, MouseButtonEventArgs e)
    {
        if (_isConnecting || _isDisconnecting) return;
        if (sender is not FrameworkElement el || el.Tag is not string id) return;
        _state.SelectedNodeId = id;
        StateStore.Save(_state);
        foreach (var c in _cards) c.IsSelected = c.Node.Id == id;
        if (CompactServerCombo != null)
        {
            _suppressCompactComboChange = true;
            try { CompactServerCombo.SelectedItem = _cards.FirstOrDefault(c => c.IsSelected); }
            finally { _suppressCompactComboChange = false; }
        }

        var node = GetSelectedNode();
        if (node == null) return;
        SyncCompactHeroVisuals();

        if (_engine.IsConnected && _engine.ActiveNode?.Id == id)
            await DisconnectAsync();
        else
            await ConnectNodeAsync(node);
    }

    private async void HeroOrb_Click(object sender, MouseButtonEventArgs e)
    {
        if (_isConnecting || _isDisconnecting) return;
        var action = TrueVpnEngine.ResolveOrbAction(_engine.IsConnected, _engine.IsReconnecting, _engine.IsKillSwitchActive);
        if (action == OrbPrimaryAction.Disconnect)
        {
            await DisconnectAsync();
            return;
        }
        // Both Connect and ReconnectUnderKillSwitch connect the selected node — NEVER silently release Kill Switch!
        var node = GetSelectedNode();
        if (node == null)
        {
            DarkDialog.Show(
                action == OrbPrimaryAction.ReconnectUnderKillSwitch
                    ? "No server is selected to reconnect. Select a server, or click 'Release Kill Switch' if you intentionally want direct internet."
                    : "Sync a subscription link or import a server first.",
                "No Server Selected",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }
        await ConnectNodeAsync(node);
    }

    private async void ReleaseKillSwitchBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_isConnecting || _isDisconnecting) return;
        var confirm = DarkDialog.Show(
            "Release the Kill Switch and allow direct (non-VPN) internet traffic on this PC?",
            "Release Kill Switch",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;
        await DisconnectAsync();
    }

    private async void TestAllBtn_Click(object sender, RoutedEventArgs e) => await RunLatencyBenchmarkAsync();

    private async void AutoBestBtn_Click(object sender, RoutedEventArgs e)
    {
        await RunLatencyBenchmarkAsync();
        var best = AllNodes().Where(n => n.LatencyMs is > 0).OrderBy(n => n.LatencyMs).FirstOrDefault();
        if (best != null)
        {
            _state.SelectedNodeId = best.Id;
            StateStore.Save(_state);
            foreach (var c in _cards) c.IsSelected = c.Node.Id == best.Id;
            UpdateHeroIdleSubtitle();
            await ConnectNodeAsync(best);
        }
        else
        {
            DarkDialog.Show("None of the servers responded to the real Xray delay test.", "No Reachable Server", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async Task RunLatencyBenchmarkAsync()
    {
        if (_engine.IsKillSwitchActive)
        {
            DarkDialog.Show(
                "The WFP Kill Switch is currently active and blocks direct probes to other servers.\n\nDisconnect, switch to Bypass IR, or enable ⚡ Turbo Fast Mode to run Ping / Auto-Best.",
                "Kill Switch Active",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        TestAllBtn.IsEnabled = false;
        AutoBestBtn.IsEnabled = false;
        TestAllBtn.Content = "Testing...";
        if (CompactPingBtn != null) { CompactPingBtn.IsEnabled = false; CompactPingBtn.Content = "…"; }
        if (CompactBestBtn != null) CompactBestBtn.IsEnabled = false;
        foreach (var c in _cards) c.IsTestingPing = true;
        try
        {
            string? physAlias = _engine.ActivePhysicalAlias;
            if (string.IsNullOrWhiteSpace(physAlias))
            {
                try { physAlias = WindowsNetworkCleaner.GetBestPhysicalUplink(TrueVpnEngine.TunInterfaceName).Alias; } catch { }
            }
            var nodes = AllNodes();
            await LatencyTester.BenchmarkAllAsync(nodes, _engine.AssetDir, physAlias, onNodeTested: tested =>
            {
                Dispatcher.BeginInvoke(() =>
                {
                    var card = _cards.FirstOrDefault(c => c.Node.Id == tested.Id);
                    if (card != null)
                    {
                        card.IsTestingPing = false;
                        card.NotifyPingChanged();
                    }
                });
            });
            foreach (var c in _cards) { c.IsTestingPing = false; c.NotifyPingChanged(); }
        }
        finally
        {
            foreach (var c in _cards) c.IsTestingPing = false;
            TestAllBtn.IsEnabled = true;
            AutoBestBtn.IsEnabled = true;
            TestAllBtn.Content = "Test Pings";
            if (CompactPingBtn != null) { CompactPingBtn.IsEnabled = true; CompactPingBtn.Content = "Ping"; }
            if (CompactBestBtn != null) CompactBestBtn.IsEnabled = true;
        }
    }

    private bool _tuneBusy;

    private async void AutoTuneBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_tuneBusy || _isConnecting || _isDisconnecting) return;
        if (_engine.IsKillSwitchActive)
        {
            DarkDialog.Show(
                "The WFP Kill Switch is active and blocks direct Path MTU / server probes.\n\nDisconnect, switch to Bypass IR, or disable Kill Switch before running Auto-Tune.",
                "Kill Switch Active",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        var choice = DarkDialog.Show(
            "Auto-Tune measures your real Path MTU (ICMP DF), RTT, jitter, packet loss, and live server latency to pick the best settings for your connection.\n\n" +
            "• Safe Mode (Recommended): keeps WFP Kill Switch, IPv6 block & strict verification ON.\n" +
            "• Unsafe Turbo: prioritizes raw speed (skips Kill Switch, firewall hardening & cleanup — use with caution).\n\n" +
            "Use the 'Default' button anytime to restore factory settings.",
            "Auto-Tune Connection Profile",
            MessageBoxButton.YesNoCancel,
            MessageBoxImage.Question,
            this,
            primaryText: "Safe Mode",
            secondaryText: "Unsafe Turbo",
            cancelText: "Cancel");
        if (choice == MessageBoxResult.Cancel) return;

        bool wantTurbo = choice == MessageBoxResult.No;
        _tuneBusy = true;
        if (AutoTuneBtn != null) AutoTuneBtn.IsEnabled = false;
        if (AutoTuneBtnLabel != null) AutoTuneBtnLabel.Text = "Tuning…";
        if (AutoTuneProgressCard != null) AutoTuneProgressCard.Visibility = Visibility.Visible;
        if (AutoTuneProgressText != null) AutoTuneProgressText.Text = "Starting Path MTU probe…";
        if (CompactAutoTuneBtn != null) { CompactAutoTuneBtn.IsEnabled = false; CompactAutoTuneBtn.Content = "…"; }
        TestAllBtn.IsEnabled = false;
        AutoBestBtn.IsEnabled = false;
        foreach (var c in _cards) c.IsTestingPing = true;

        try
        {
            string? physAlias = _engine.ActivePhysicalAlias;
            if (string.IsNullOrWhiteSpace(physAlias))
            {
                try { physAlias = WindowsNetworkCleaner.GetBestPhysicalUplink(TrueVpnEngine.TunInterfaceName).Alias; } catch { }
            }
            var nodes = AllNodes();
            var preferredNode = _engine.ActiveNode ?? GetSelectedNode();
            var res = await ConnectionTuner.RunAsync(
                nodes,
                unsafeTurboMode: wantTurbo,
                _engine.AssetDir,
                physAlias,
                onProgress: msg => Dispatcher.BeginInvoke(() =>
                {
                    HeaderStatusText.Text = msg;
                    if (AutoTuneProgressText != null) AutoTuneProgressText.Text = msg;
                    if (CompactHeroSubText != null) CompactHeroSubText.Text = msg;
                }),
                onNodeTested: tested => Dispatcher.BeginInvoke(() =>
                {
                    var card = _cards.FirstOrDefault(c => c.Node.Id == tested.Id);
                    if (card != null)
                    {
                        card.IsTestingPing = false;
                        card.NotifyPingChanged();
                    }
                }),
                preferredNode: preferredNode);

            foreach (var c in _cards) { c.IsTestingPing = false; c.NotifyPingChanged(); }
            var bestSummary = res.BestNode != null
                ? $"{res.BestNode.Name} ({res.BestNode.LatencyMs} ms)"
                : "No reachable server found";
            var modeLabel = wantTurbo ? "Unsafe Turbo (Kill Switch OFF)" : "Safe Mode (Kill Switch ON)";

            var mtuNote = res.MtuProbeInconclusive ? " (inconclusive — ICMP blocked, safe fallback)" : " (verified unfragmented)";
            var apply = DarkDialog.Show(
                $"Measured on {res.ProbeTarget}:\n" +
                $"• Path MTU: {res.PathMtu}{mtuNote}\n" +
                $"• Avg RTT / Jitter / Loss: {res.AvgRttMs} ms / {res.JitterMs} ms / {res.PacketLossPct}%\n\n" +
                $"Recommended Profile ({modeLabel}):\n" +
                $"• TUN MTU: {res.RecommendedMtu}\n" +
                $"• TCP Buffer: {res.RecommendedTcpBuffer}\n" +
                $"• QUIC (UDP:443): {(res.RecommendedBlockQuic ? "Blocked (TCP/HTTP2)" : "Allowed (HTTP/3)")}\n" +
                $"• Fastest Server: {bestSummary}\n\n" +
                "Apply these tuned settings now?",
                "Auto-Tune Complete",
                MessageBoxButton.YesNo,
                wantTurbo ? MessageBoxImage.Warning : MessageBoxImage.Information,
                this,
                primaryText: "Apply Profile",
                secondaryText: "Keep Current");

            if (apply == MessageBoxResult.Yes)
            {
                _state.CustomTunMtu = res.RecommendedMtu;
                _state.CustomTcpBufferSize = res.RecommendedTcpBuffer;
                _state.TurboFastMode = wantTurbo;
                _state.BlockQuic = res.RecommendedBlockQuic;
                _state.KillSwitchEnabled = res.RecommendedKillSwitch;
                if (wantTurbo && _state.RouteMode == VpnRouteMode.StrictAntiLeak)
                    _state.RouteMode = VpnRouteMode.GlobalTrueVpn;
                if (res.BestNode != null)
                    _state.SelectedNodeId = res.BestNode.Id;

                _engine.CustomTunMtu = _state.CustomTunMtu;
                _engine.CustomTcpBufferSize = _state.CustomTcpBufferSize;
                _engine.TurboFastMode = _state.TurboFastMode;
                _engine.BlockQuic = _state.BlockQuic;
                _engine.KillSwitchEnabled = _state.KillSwitchEnabled;

                TurboModeToggle.IsChecked = _state.TurboFastMode;
                CompactTurboToggle.IsChecked = _state.TurboFastMode;
                KillSwitchToggle.IsChecked = _state.KillSwitchEnabled;
                CompactKillSwitchToggle.IsChecked = _state.KillSwitchEnabled;
                BlockQuicToggle.IsChecked = _state.BlockQuic;
                SyncRouteRadios(_state.RouteMode);
                StateStore.Save(_state);
                RebuildServerCards();
                SyncTurboToggleVisuals();
                UpdateRouteDetailText();
                _engine.Log($"[AutoTune] Applied {(wantTurbo ? "Unsafe Turbo" : "Safe")} profile: PathMTU={res.PathMtu} -> MTU={res.RecommendedMtu}, Buf={res.RecommendedTcpBuffer}, QUIC={(res.RecommendedBlockQuic ? "OFF" : "ON")}, Best={bestSummary}.");

                if (res.BestNode != null)
                    await ConnectNodeAsync(res.BestNode);
            }
            else
            {
                SyncCompactHeroVisuals();
            }
        }
        catch (Exception ex)
        {
            DarkDialog.Show($"Auto-Tune failed: {ex.Message}", "Auto-Tune Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _tuneBusy = false;
            foreach (var c in _cards) c.IsTestingPing = false;
            if (AutoTuneBtn != null) AutoTuneBtn.IsEnabled = true;
            if (AutoTuneBtnLabel != null) AutoTuneBtnLabel.Text = "Auto-Tune";
            if (AutoTuneProgressCard != null) AutoTuneProgressCard.Visibility = Visibility.Collapsed;
            if (CompactAutoTuneBtn != null) { CompactAutoTuneBtn.IsEnabled = true; CompactAutoTuneBtn.Content = "Tune"; }
            TestAllBtn.IsEnabled = true;
            AutoBestBtn.IsEnabled = true;
            SyncCompactHeroVisuals();
        }
    }

    private async void ResetDefaultTuningBtn_Click(object sender, RoutedEventArgs e)
    {
        _state.CustomTunMtu = null;
        _state.CustomTcpBufferSize = null;
        _state.TurboFastMode = false;
        _state.KillSwitchEnabled = true;
        _state.BlockQuic = true;
        _state.RouteMode = VpnRouteMode.GlobalTrueVpn;

        _engine.CustomTunMtu = null;
        _engine.CustomTcpBufferSize = null;
        _engine.TurboFastMode = false;
        _engine.KillSwitchEnabled = true;
        _engine.BlockQuic = true;

        TurboModeToggle.IsChecked = false;
        CompactTurboToggle.IsChecked = false;
        KillSwitchToggle.IsChecked = true;
        CompactKillSwitchToggle.IsChecked = true;
        BlockQuicToggle.IsChecked = true;
        SyncRouteRadios(_state.RouteMode);
        StateStore.Save(_state);
        SyncTurboToggleVisuals();
        UpdateRouteDetailText();
        _engine.Log($"[AutoTune] Restored factory defaults (Global, MTU {TrueVpnEngine.TunMtu}, {TrueVpnEngine.TunTcpBufferSize}, KillSwitch ON, QUIC blocked).");

        if (_engine.IsConnected && _engine.ActiveNode != null && !_isConnecting && !_isDisconnecting)
            await ConnectNodeAsync(_engine.ActiveNode);
    }

    private async void RouteMode_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || RouteGlobalRadio == null || RouteBypassIranRadio == null || RouteStrictRadio == null) return;
        var mode = RouteStrictRadio.IsChecked == true ? VpnRouteMode.StrictAntiLeak
                 : RouteBypassIranRadio.IsChecked == true ? VpnRouteMode.BypassIran
                 : VpnRouteMode.GlobalTrueVpn;
        await ApplyRouteModeAsync(mode);
    }

    private async void CompactRouteMode_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || CompactGlobalRadio == null || CompactBypassRadio == null || CompactStrictRadio == null) return;
        var mode = CompactStrictRadio.IsChecked == true ? VpnRouteMode.StrictAntiLeak
                 : CompactBypassRadio.IsChecked == true ? VpnRouteMode.BypassIran
                 : VpnRouteMode.GlobalTrueVpn;
        await ApplyRouteModeAsync(mode);
    }

    private async Task ApplyRouteModeAsync(VpnRouteMode mode)
    {
        if (_state.RouteMode == mode) return;
        _state.RouteMode = mode;
        SyncRouteRadios(mode);
        if (_state.RouteMode == VpnRouteMode.StrictAntiLeak && _state.TurboFastMode)
        {
            _state.TurboFastMode = false;
            _engine.TurboFastMode = false;
            if (TurboModeToggle != null) TurboModeToggle.IsChecked = false;
            if (CompactTurboToggle != null) CompactTurboToggle.IsChecked = false;
        }
        StateStore.Save(_state);
        SyncTurboToggleVisuals();
        UpdateRouteDetailText();
        if (_engine.IsConnected && _engine.ActiveNode != null && !_isConnecting)
        {
            await ConnectNodeAsync(_engine.ActiveNode);
        }
    }

    private void UpdateRouteDetailText()
    {
        if (RouteModeDetailLine1 == null || RouteModeDetailLine2 == null) return;
        var profile = TrueVpnEngine.ResolveSessionProfile(_state.TurboFastMode, _state.RouteMode, _state.BlockQuic, _state.CustomTunMtu, _state.CustomTcpBufferSize);
        var tunedTag = _state.CustomTunMtu != null || _state.CustomTcpBufferSize != null ? " · Tuned" : "";
        if (SidebarProfileHintText != null)
        {
            var kind = _state.CustomTunMtu != null || _state.CustomTcpBufferSize != null ? "Tuned" : (_state.TurboFastMode ? "Turbo" : "Default");
            SidebarProfileHintText.Text = $"{kind}: {profile.Mtu} · {profile.TcpBufferSize}";
        }
        if (_state.RouteMode == VpnRouteMode.StrictAntiLeak)
        {
            RouteModeDetailLine1.Text = $"STRICT ANTI-LEAK · MTU {profile.Mtu} · {profile.TcpBufferSize}{tunedTag}";
            RouteModeDetailLine2.Text = "DNS: DoH-only · WebRTC STUN / DoT / IPv6 BLOCKED";
            if (RouteModeDetailLine3 != null) RouteModeDetailLine3.Text = "Clean Mode: Full backup + fail-closed WFP locks";
        }
        else if (_state.TurboFastMode)
        {
            var modeTag = _state.RouteMode == VpnRouteMode.BypassIran ? "Bypass IR" : "Global";
            RouteModeDetailLine1.Text = $"⚡ TURBO ({modeTag}) · MTU {profile.Mtu} · {profile.TcpBufferSize}{tunedTag}";
            RouteModeDetailLine2.Text = "Instant connect · QUIC/HTTP3 ON · KS/Firewall off";
            if (RouteModeDetailLine3 != null) RouteModeDetailLine3.Text = "⚠ Speed only — not recommended for sensitive use";
        }
        else if (_state.RouteMode == VpnRouteMode.BypassIran)
        {
            RouteModeDetailLine1.Text = $"Bypass IR · MTU {profile.Mtu} · {profile.TcpBufferSize}{tunedTag}";
            RouteModeDetailLine2.Text = "DNS: DoH + direct IR DNS (anti-sinkhole)";
            if (RouteModeDetailLine3 != null) RouteModeDetailLine3.Text = "Clean Mode: Auto-clears WinINet / PAC";
        }
        else
        {
            var ksLabel = _state.KillSwitchEnabled ? "WFP Kill Switch ON" : "Kill Switch OFF";
            var quicLabel = _state.BlockQuic ? "QUIC off" : "QUIC/HTTP3 on";
            RouteModeDetailLine1.Text = $"TUN: MTU {profile.Mtu} · {profile.TcpBufferSize}{tunedTag} · {ksLabel}";
            RouteModeDetailLine2.Text = $"DNS: DoH 1.1.1.1 / 8.8.8.8 · {quicLabel}";
            if (RouteModeDetailLine3 != null) RouteModeDetailLine3.Text = "Clean Mode: Auto-clears WinINet / PAC";
        }
    }

    private async Task ConnectNodeAsync(ServerNode node)
    {
        if (!_isAdmin)
        {
            DarkDialog.Show("Administrator rights are required to attach the Wintun VPN adapter and OS routing table. Right-click XGate and Run as Administrator.", "Administrator Required", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (TrueVpnEngine.IsUnencryptedNode(node))
        {
            var confirm = DarkDialog.Show(
                $"Security Warning:\n\nThe selected node '{node.Name}' ({node.ProtocolBadge}) has NO transport encryption (security=none).\nYour traffic between this PC and the server would be sent in plaintext.\n\nConnect anyway?",
                "Unencrypted Server Link",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes) return;
        }

        _isConnecting = true;
        HeroTriageBox.Visibility = Visibility.Collapsed;
        SyncKillSwitchBanner();
        SetOrbVisualState("connecting");
        HeroTitleText.Text = "Connecting...";
        HeroSubtitleText.Text = $"{node.Name} · Starting Xray & Wintun";
        HeaderStatusText.Text = $"Connecting · {node.Name}";
        HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("AccentIndigo");
        SyncCompactHeroVisuals();

        try
        {
            // Run ENTIRE engine connect pipeline off the UI thread so Shamsa animation & clicks stay locked at 60-144 FPS!
            // Never pass unrelated subscription server IPs to the Kill Switch — native WFP allows ONLY xray.exe -> active server IP:port.
            var routeMode = _state.RouteMode;
            await Task.Run(() => _engine.ConnectAsync(node, routeMode, enforceCleanNetwork: true));
            _isConnecting = false;
            SyncKillSwitchBanner();
            SetOrbVisualState("connected");
            if (_engine.IsActiveSessionTurbo)
            {
                HeroTitleText.Text = "⚡ Turbo Connected";
                var exitSuffix = !string.IsNullOrWhiteSpace(_engine.VerifiedExitIp)
                    ? $"Exit {_engine.VerifiedExitIp}"
                    : $"MTU {TrueVpnEngine.TurboTunMtu}";
                HeroSubtitleText.Text = $"{node.Name} · {node.ProtocolBadge} · {exitSuffix}";
                HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusGreen");
                HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("TextPrimary");
                HeaderStatusText.Text = $"⚡ Turbo · {node.Name}";
            }
            else if (_engine.IsExitVerified)
            {
                HeroTitleText.Text = "VPN Connected";
                var exitSuffix = !string.IsNullOrWhiteSpace(_engine.VerifiedExitIp)
                    ? $"Exit {_engine.VerifiedExitIp}"
                    : "Verified 204";
                HeroSubtitleText.Text = $"{node.Name} · {node.ProtocolBadge} · {exitSuffix}";
                HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusGreen");
                HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("TextPrimary");
                HeaderStatusText.Text = $"Connected · {node.Name} · {exitSuffix}";
            }
            else
            {
                HeroTitleText.Text = "Tunnel Unverified";
                HeroSubtitleText.Text = $"{node.Name} · Exit probe failed — open Diagnostics";
                HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusAmber");
                HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("StatusAmber");
                HeaderStatusText.Text = $"Tunnel Unverified · {node.Name}";
            }
            SyncCompactHeroVisuals();
        }
        catch (Exception ex)
        {
            _isConnecting = false;
            SetOrbVisualState("idle");
            if (_engine.IsKillSwitchActive)
            {
                HeroTitleText.Text = "Kill Switch Active";
                HeroSubtitleText.Text = "Switch failed · Tap orb to retry or click Release Kill Switch";
                HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusRed");
                HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("StatusRed");
                HeaderStatusText.Text = "Kill Switch Active (Traffic Locked)";
            }
            else
            {
                HeroTitleText.Text = "Tap to Connect";
                UpdateHeroIdleSubtitle();
                HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("TextMuted");
                HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("TextSecondary");
                HeaderStatusText.Text = "Disconnected";
            }
            SyncKillSwitchBanner();
            SyncCompactHeroVisuals();
            HeroTriageTitle.Text = "Checking whether it's your PC or the server...";
            HeroTriageFa.Text = "در حال بررسی علت خطا...";
            HeroTriageBox.Visibility = Visibility.Visible;
            _ = Task.Run(async () =>
            {
                try
                {
                    var v = await NetworkDoctor.RunQuickTriageAsync(_engine, node);
                    await Dispatcher.InvokeAsync(() =>
                    {
                        HeroTriageTitle.Text = v.TitleEn;
                        HeroTriageFa.Text = $"{v.TitleFa}\n{v.ActionFa}";
                        HeroTriageTitle.Foreground = v.Kind == VerdictKind.ServerUnreachable
                            ? (System.Windows.Media.Brush)FindResource("StatusRed")
                            : (System.Windows.Media.Brush)FindResource("StatusAmber");
                    });
                }
                catch
                {
                    await Dispatcher.InvokeAsync(() =>
                    {
                        HeroTriageTitle.Text = ex.Message;
                        HeroTriageFa.Text = "روی Open Doctor & Fix بزنید تا مشکل دقیق پیدا و رفع شود.";
                    });
                }
            });
        }
    }

    private void OpenDoctorBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_state.CompactMode) ApplyLayoutMode(compact: false, saveState: false);
        NavBtn_Click(NavLogsBtn, new RoutedEventArgs());
        _ = ExecuteDiagnosisAsync();
    }

    private async Task DisconnectAsync()
    {
        if (_isDisconnecting) return;
        _isDisconnecting = true;
        SetOrbVisualState("disconnecting");
        HeroTitleText.Text = "Disconnecting...";
        HeroSubtitleText.Text = "Closing tunnel & verifying OS restore…";
        HeaderStatusText.Text = "Disconnecting…";
        HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusAmber");
        bool cleanDisconnect = false;
        try
        {
            // Keep UI completely fluid while tearing down tun2socks, xray, native WFP & kernel bypass routes!
            cleanDisconnect = await Task.Run(() => _engine.DisconnectAsync());
        }
        finally
        {
            _isDisconnecting = false;
            SetOrbVisualState("idle");
            if (_engine.IsKillSwitchActive)
            {
                HeroTitleText.Text = "Kill Switch Active";
                HeroSubtitleText.Text = "Removal failed · Click Release Kill Switch to retry";
                HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("StatusRed");
                HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("StatusRed");
                HeaderStatusText.Text = "Kill Switch Removal Failed";
            }
            else
            {
                HeroTitleText.Text = "Tap to Connect";
                UpdateHeroIdleSubtitle();
                HeaderStatusDot.Fill = (System.Windows.Media.Brush)FindResource("TextMuted");
                HeaderStatusText.Foreground = (System.Windows.Media.Brush)FindResource("TextSecondary");
                HeaderStatusText.Text = "Disconnected";
            }
            SyncKillSwitchBanner();
            SyncCompactHeroVisuals();

            if (!cleanDisconnect && !string.IsNullOrWhiteSpace(_engine.LastDisconnectWarning))
            {
                DarkDialog.Show(
                    _engine.LastDisconnectWarning,
                    _engine.IsKillSwitchActive ? "Kill Switch Removal Failed" : "Network Restore Warning",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
        }
    }

    private static void FadeElement(UIElement el, double to, int ms)
    {
        var anim = new DoubleAnimation(to, TimeSpan.FromMilliseconds(ms))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        el.BeginAnimation(UIElement.OpacityProperty, anim);
    }

    private void SetOrbVisualState(string state)
    {
        var pulseSb = (Storyboard)FindResource("OrbPulseStoryboard");
        var connectSb = (Storyboard)FindResource("ConnectingLionSunStoryboard");
        var connectedHaloSb = (Storyboard)FindResource("ConnectedHaloStoryboard");
        var tricolourRing = (System.Windows.Media.Brush)FindResource("IranTricolourRingBrush");

        if (state == "connected")
        {
            if (_connectingAnimRunning) { connectSb.Stop(this); _connectingAnimRunning = false; }
            FadeElement(OrbLionOverlay, 0.0, 380);
            FadeElement(OrbInnerShine, 0.0, 420);
            FadeElement(OrbBloom, 0.0, 480);
            FadeElement(OrbSwordArc, 0.0, 260);
            // Keep just the Persian halo (Shamsa + Astrolabe) turning slowly at low opacity!
            FadeElement(OrbShamsa, 0.24, 520);
            FadeElement(OrbAstrolabe, 0.20, 520);
            OrbPowerIcon.Stroke = new SolidColorBrush(System.Windows.Media.Color.FromRgb(56, 204, 146));
            FadeElement(OrbPowerIcon, 1.0, 320);

            OrbOuterRing.Stroke = tricolourRing;
            FadeElement(OrbOuterRing, 0.96, 300);
            OrbPulseRing.Stroke = tricolourRing;
            if (!_pulseRunning) { pulseSb.Begin(this, true); _pulseRunning = true; }
            if (!_connectedHaloRunning) { connectedHaloSb.Begin(this, true); _connectedHaloRunning = true; }
        }
        else if (state == "connecting")
        {
            if (_connectedHaloRunning) { connectedHaloSb.Stop(this); _connectedHaloRunning = false; }
            if (_pulseRunning) { pulseSb.Stop(this); _pulseRunning = false; }
            FadeElement(OrbPulseRing, 0.0, 180);
            OrbOuterRing.Stroke = tricolourRing;
            FadeElement(OrbOuterRing, 1.0, 240);

            // Fade power icon out cleanly so the shining Lion & Sun + Shamsa own the orb!
            FadeElement(OrbPowerIcon, 0.0, 180);
            FadeElement(OrbSwordArc, 0.95, 260);
            FadeElement(OrbAstrolabe, 0.78, 360);
            FadeElement(OrbShamsa, 0.84, 360);
            if (!_connectingAnimRunning) { connectSb.Begin(this, true); _connectingAnimRunning = true; }
        }
        else if (state == "disconnecting")
        {
            if (_connectingAnimRunning) { connectSb.Stop(this); _connectingAnimRunning = false; }
            if (_connectedHaloRunning) { connectedHaloSb.Stop(this); _connectedHaloRunning = false; }
            if (_pulseRunning) { pulseSb.Stop(this); _pulseRunning = false; }
            FadeElement(OrbLionOverlay, 0.0, 200);
            FadeElement(OrbInnerShine, 0.0, 220);
            FadeElement(OrbBloom, 0.0, 240);
            FadeElement(OrbSwordArc, 0.0, 200);
            FadeElement(OrbShamsa, 0.0, 220);
            FadeElement(OrbAstrolabe, 0.14, 220);
            FadeElement(OrbOuterRing, 0.60, 220);
            OrbPowerIcon.Stroke = (System.Windows.Media.Brush)FindResource("StatusAmber");
            FadeElement(OrbPowerIcon, 0.72, 220);
        }
        else
        {
            if (_connectingAnimRunning) { connectSb.Stop(this); _connectingAnimRunning = false; }
            if (_connectedHaloRunning) { connectedHaloSb.Stop(this); _connectedHaloRunning = false; }
            if (_pulseRunning) { pulseSb.Stop(this); _pulseRunning = false; }
            FadeElement(OrbLionOverlay, 0.0, 240);
            FadeElement(OrbInnerShine, 0.0, 240);
            FadeElement(OrbBloom, 0.0, 280);
            FadeElement(OrbSwordArc, 0.0, 200);
            FadeElement(OrbShamsa, 0.0, 240);
            FadeElement(OrbAstrolabe, 0.0, 280);
            OrbOuterRing.Stroke = tricolourRing;
            FadeElement(OrbOuterRing, 0.46, 260);
            OrbPulseRing.Stroke = tricolourRing;
            FadeElement(OrbPulseRing, 0.14, 260);
            OrbPowerIcon.Stroke = (System.Windows.Media.Brush)FindResource("TextPrimary");
            FadeElement(OrbPowerIcon, 1.0, 260);
        }
    }

    private void PollStatsTick()
    {
        _engine.SampleStats();

        if (_sparkSamples.Count >= 48) _sparkSamples.Dequeue();
        double sample = _engine.IsConnected ? (_engine.RxRateBps + _engine.TxRateBps) / 1024.0 : 0.0;
        _sparkSamples.Enqueue(sample);
        bool allZero = !_engine.IsConnected && sample == 0.0 && _sparkSamples.All(v => v == 0.0);
        if (!(allZero && _lastSparkZero))
        {
            _lastSparkZero = allZero;
            RedrawSparkline();
        }

        var downStr = FormatRate(_engine.RxRateBps);
        var upStr = FormatRate(_engine.TxRateBps);
        HomeDownText.Text = $"↓ {downStr}";
        HomeUpText.Text = $"↑ {upStr}";
        HomeTotalText.Text = $"{(_engine.RxBytes + _engine.TxBytes) / 1_048_576.0:F1} MB";

        string uptimeStr = "00:00:00";
        if (_engine.IsConnected && _engine.ConnectedSinceUnix > 0)
        {
            var span = TimeSpan.FromSeconds(Math.Max(0, DateTimeOffset.UtcNow.ToUnixTimeSeconds() - _engine.ConnectedSinceUnix));
            uptimeStr = span.ToString(@"hh\:mm\:ss", System.Globalization.CultureInfo.InvariantCulture);
        }
        HomeUptimeText.Text = uptimeStr;
        if (_engine.IsConnected)
            SyncCompactHeroVisuals(downStr, upStr);

        // Check Windows proxy pollution every 5 seconds OFF the UI thread to keep animations & scrolling silky smooth
        _tickCounter++;
        if (_tickCounter % 5 == 1 && Interlocked.CompareExchange(ref _cleaningInFlight, 1, 0) == 0)
        {
            bool activeConnected = _engine.IsConnected;
            bool activeTurbo = _engine.IsActiveSessionTurbo || (_state.TurboFastMode && _state.RouteMode != VpnRouteMode.StrictAntiLeak);
            bool isAdm = _isAdmin;
            _ = Task.Run(() =>
            {
                try
                {
                    var pollution = WindowsNetworkCleaner.InspectPollution();
                    Dispatcher.BeginInvoke(() =>
                    {
                        if (pollution.IsPolluted)
                        {
                            StaleProxyDetailText.Text = pollution.Summary;
                            StaleProxyBox.Visibility = Visibility.Visible;
                            CleanNetStatusText.Text = "Proxy Detected (Tap Clean)";
                        }
                        else
                        {
                            StaleProxyBox.Visibility = Visibility.Collapsed;
                            CleanNetStatusText.Text = !isAdm
                                ? "Run as Admin for True VPN"
                                : activeTurbo
                                    ? (activeConnected ? "⚡ Turbo Fast Active (No KS)" : "⚡ Turbo Fast Ready")
                                    : (activeConnected ? "True TUN + IPv6 Block Active" : "Ready (Settings Backed Up on Connect)");
                        }
                    });
                }
                finally
                {
                    Interlocked.Exchange(ref _cleaningInFlight, 0);
                }
            });
        }

        // Only update LogsTextBox when new log lines actually arrive (preserves scroll & selection)
        var logText = string.Join(Environment.NewLine, _engine.GetRecentLogs());
        if (!string.Equals(logText, _lastLogSnapshot, StringComparison.Ordinal))
        {
            _lastLogSnapshot = logText;
            LogsTextBox.Text = logText;
        }
    }

    private void SparkCanvas_SizeChanged(object sender, SizeChangedEventArgs e) => RedrawSparkline();

    private void RedrawSparkline()
    {
        if (SparkCanvas == null || SparkCanvas.ActualWidth < 20 || SparkCanvas.ActualHeight < 20) return;
        double w = SparkCanvas.ActualWidth;
        double h = SparkCanvas.ActualHeight;
        var arr = _sparkSamples.ToArray();
        double max = Math.Max(100.0, arr.Max() * 1.15);

        var pts = new PointCollection(arr.Length);
        var area = new PointCollection(arr.Length + 2) { new System.Windows.Point(0, h) };
        for (int i = 0; i < arr.Length; i++)
        {
            double x = i * (w / Math.Max(1, arr.Length - 1));
            double y = h - 6 - ((arr[i] / max) * (h - 14));
            pts.Add(new System.Windows.Point(x, y));
            area.Add(new System.Windows.Point(x, y));
        }
        area.Add(new System.Windows.Point(w, h));
        SparkLine.Points = pts;
        SparkArea.Points = area;
    }

    private static string FormatRate(long bps)
    {
        if (bps >= 1_048_576) return $"{bps / 1_048_576.0:F2} MB/s";
        if (bps >= 1024) return $"{bps / 1024.0:F0} KB/s";
        return $"{bps} B/s";
    }

    private void ClearSysProxyBtn_Click(object sender, RoutedEventArgs e)
    {
        _engine.ForceCleanWindowsNetwork(clearEnvVars: true);
        var pollution = WindowsNetworkCleaner.InspectPollution();
        StaleProxyBox.Visibility = pollution.IsPolluted ? Visibility.Visible : Visibility.Collapsed;
        CleanNetStatusText.Text = pollution.IsPolluted ? pollution.Summary : "Clean Network Enforced";
    }

    private void CopyLogsBtn_Click(object sender, RoutedEventArgs e)
    {
        System.Windows.Clipboard.SetText(LogsTextBox.Text ?? "");
    }

    private async void RunDiagnosisBtn_Click(object sender, RoutedEventArgs e) => await ExecuteDiagnosisAsync();

    private async Task ExecuteDiagnosisAsync()
    {
        if (_diagBusy) return;
        _diagBusy = true;
        RunDiagnosisBtn.IsEnabled = false;
        FixAllBtn.IsEnabled = false;
        RunDiagnosisBtn.Content = "Scanning...";
        DiagSummaryTitle.Text = "Checking whether the issue is your PC, ISP, browser, or the server...";
        DiagSummaryFa.Text = "در حال بررسی ۱۵ مورد واقعی (پروکسی، ساعت، IPv6، WebRTC، DNS، Gemini)...";
        DiagSummaryAction.Visibility = Visibility.Collapsed;
        DiagSummaryDot.Fill = (System.Windows.Media.Brush)FindResource("AccentIndigo");
        try
        {
            var report = await Task.Run(() => NetworkDoctor.RunFullDiagnosisAsync(_engine, GetSelectedNode()));
            _lastDiagReport = report;
            var verdict = report.ComputeVerdict(_engine.IsConnected);
            DiagItemsList.ItemsSource = report.Items.Select(i => new DiagnosticItemViewModel { Item = i }).ToList();
            if (DiagEmptyState != null) DiagEmptyState.Visibility = Visibility.Collapsed;
            if (DiagResultsScroll != null) DiagResultsScroll.Visibility = Visibility.Visible;
            DiagSummaryMeta.Text = $"{verdict.BadgeEn} · {report.PassCount} OK / {report.WarnCount}W / {report.FailCount}F";
            DiagSummaryTitle.Text = verdict.TitleEn;
            DiagSummaryFa.Text = verdict.TitleFa;
            DiagSummaryAction.Text = $"{verdict.ActionEn}  |  {verdict.ActionFa}";
            DiagSummaryAction.Visibility = Visibility.Visible;

            if (verdict.Kind == VerdictKind.ServerUnreachable)
            {
                DiagSummaryDot.Fill = (System.Windows.Media.Brush)FindResource("StatusRed");
                DiagSummaryBanner.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(110, 239, 68, 68));
            }
            else if (verdict.Kind == VerdictKind.UserPcOrIspIssue)
            {
                DiagSummaryDot.Fill = (System.Windows.Media.Brush)FindResource("StatusAmber");
                DiagSummaryBanner.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(110, 245, 158, 11));
            }
            else
            {
                DiagSummaryDot.Fill = (System.Windows.Media.Brush)FindResource("StatusGreen");
                DiagSummaryBanner.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(95, 16, 185, 129));
            }
            FixAllBtn.IsEnabled = report.FixableCount > 0;
            _engine.Log($"[Doctor] Verdict={verdict.BadgeEn} ({report.PassCount} OK, {report.WarnCount} Warn, {report.FailCount} Fail).");
        }
        catch (Exception ex)
        {
            DiagSummaryTitle.Text = $"Diagnosis error: {ex.Message}";
            DiagSummaryDot.Fill = (System.Windows.Media.Brush)FindResource("StatusRed");
        }
        finally
        {
            RunDiagnosisBtn.Content = "Run Diagnosis";
            RunDiagnosisBtn.IsEnabled = true;
            _diagBusy = false;
        }
    }

    private async void FixSingleDiagBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_diagBusy || _lastDiagReport == null) return;
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string id) return;
        var item = _lastDiagReport.Items.FirstOrDefault(i => i.Id == id);
        if (item?.FixAsync == null) return;

        _diagBusy = true;
        btn.IsEnabled = false;
        btn.Content = "Fixing...";
        try
        {
            var result = await Task.Run(() => item.FixAsync(CancellationToken.None));
            _engine.Log($"[Doctor] Fixed '{item.Title}': {result}");
            DarkDialog.Show(result, $"Fixed: {item.Title}", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            DarkDialog.Show($"Fix failed: {ex.Message}", "Auto-Fix Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _diagBusy = false;
        }
        await ExecuteDiagnosisAsync();
    }

    private async void FixAllBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_diagBusy || _lastDiagReport == null) return;
        var fixable = _lastDiagReport.Items.Where(i => i.CanFix && i.FixAsync != null && i.Severity != DiagnosticSeverity.Pass).ToList();
        if (fixable.Count == 0) return;

        _diagBusy = true;
        FixAllBtn.IsEnabled = false;
        RunDiagnosisBtn.IsEnabled = false;
        var results = new List<string>();
        try
        {
            foreach (var it in fixable)
            {
                try
                {
                    var r = await Task.Run(() => it.FixAsync!(CancellationToken.None));
                    results.Add($"• {it.Title}: {r}");
                    _engine.Log($"[Doctor] Auto-fix '{it.Title}': {r}");
                }
                catch (Exception ex)
                {
                    results.Add($"• {it.Title}: FAILED ({ex.Message})");
                }
            }
            DarkDialog.Show(string.Join("\n\n", results), "Auto-Fix Complete", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        finally
        {
            RunDiagnosisBtn.IsEnabled = true;
            _diagBusy = false;
        }
        await ExecuteDiagnosisAsync();
    }

    private async void RescueNetBtn_Click(object sender, RoutedEventArgs e)
    {
        var ans = DarkDialog.Show(
            "Emergency Network Reset will:\n\n• Disconnect XGate VPN\n• Clear all Windows proxies, PAC & proxy env vars\n• Remove stale VPN split routes\n• Reset physical adapter DNS to DHCP & restore IPv6\n• Remove Chrome/Edge QUIC policy override\n• Flush DNS & reset Winsock catalog\n\nContinue?",
            "Reset Windows Network",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (ans != MessageBoxResult.Yes) return;

        try
        {
            if (_engine.IsConnected) await DisconnectAsync();
            var summary = await Task.Run(() => NetworkDoctor.EmergencyResetNetworkAsync(_engine));
            _engine.Log($"[Doctor] Emergency Reset: {summary}");
            DarkDialog.Show(summary, "Network Reset Done", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            DarkDialog.Show($"Reset error: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        await ExecuteDiagnosisAsync();
    }

    private void CopyDiagReportBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_lastDiagReport == null)
        {
            DarkDialog.Show("Run Full Diagnosis first.", "No Report Yet", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var text = _lastDiagReport.ToSupportText(UpdateChecker.CurrentVersion, _engine.IsConnected, _engine.ActiveNode?.Name, _engine.VerifiedExitIp);
        System.Windows.Clipboard.SetText(text);
        DiagSummaryMeta.Text = "Copied privacy-safe report!";
    }

    private void RefreshCoreGeoBadge()
    {
        try
        {
            var xVer = CoreUpdater.ReadXrayVersion(CoreUpdater.ResolveActiveXrayExe(_engine.AssetDir));
            var gAge = GeoDataManager.GetActiveGeoAgeDays(_engine.AssetDir);
            CoreGeoVersionText.Text = $"Xray {xVer} · IR {gAge:F0}d";
        }
        catch { }
    }

    private void ApplyPendingUpdateVisuals(WindowsUpdateManifest? upd)
    {
        _pendingUpdate = upd;
        if (upd != null)
        {
            UpdateBannerTitle.Text = upd.HasPatch ? $"Update v{upd.Version} (~{Math.Max(0.1, upd.PatchSizeBytes / 1048576.0):F1} MB)" : $"Update v{upd.Version} Ready";
            UpdateBannerDetail.Text = string.IsNullOrWhiteSpace(upd.Changelog)
                ? (upd.HasPatch ? "Signed in-app update (ECDSA P-256 + SHA-256)." : "Signed HTTPS update available.")
                : upd.Changelog;
            InstallUpdateBtn.Content = upd.HasPatch ? "Update & Restart" : "Download & Install";
            UpdateBannerBox.Visibility = Visibility.Visible;

            if (CompactUpdateBtn != null)
            {
                CompactUpdateBtn.Content = $"v{upd.Version}";
                CompactUpdateBtn.Foreground = (System.Windows.Media.Brush)FindResource("StatusGreen");
                CompactUpdateBtn.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(140, 16, 185, 129));
            }
        }
        else
        {
            UpdateBannerBox.Visibility = Visibility.Collapsed;
            if (CompactUpdateBtn != null)
            {
                CompactUpdateBtn.Content = "Upd";
                CompactUpdateBtn.Foreground = (System.Windows.Media.Brush)FindResource("TextMuted");
                CompactUpdateBtn.BorderBrush = System.Windows.Media.Brushes.Transparent;
            }
        }
    }

    private async Task AutoCheckUpdatesSilentlyAsync()
    {
        try
        {
            // Background startup:
            // 1) Refresh pure DATA Iran geoip/geosite rules (non-executable, SHA-256 + CIDR-bounded, Admin-locked) if >7d old.
            // 2) Check for app update banner ONLY — NEVER download or replace executable xray.exe/tun2socks.exe without user click.
            await Task.Delay(4000);
            if (_isAdmin && GeoDataManager.NeedsBackgroundRefresh(_engine.AssetDir))
            {
                var (geoOk, geoMsg) = await GeoDataManager.RefreshAsync();
                _engine.Log($"[Geo] Auto-refresh ({(geoOk ? "OK" : "Skipped")}): {geoMsg}");
            }
            await Dispatcher.InvokeAsync(RefreshCoreGeoBadge);
            var upd = await UpdateChecker.CheckForUpdateAsync();
            if (upd != null)
            {
                await Dispatcher.InvokeAsync(() => ApplyPendingUpdateVisuals(upd));
            }
        }
        catch { }
    }

    private async void CompactUpdateBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_isUpdating) return;
        if (_pendingUpdate != null)
        {
            var sizeMb = _pendingUpdate.HasPatch
                ? $"{Math.Max(0.1, _pendingUpdate.PatchSizeBytes / 1048576.0):F1} MB delta patch"
                : $"{Math.Max(1.0, _pendingUpdate.SizeBytes / 1048576.0):F1} MB setup";
            var confirm = DarkDialog.Show(
                $"XGate v{_pendingUpdate.Version} is ready ({sizeMb}, ECDSA P-256 verified).\n\nDownload, install, and restart XGate now?",
                $"Install XGate v{_pendingUpdate.Version}",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm == MessageBoxResult.Yes)
                await InstallPendingUpdateAsync();
            return;
        }
        CheckUpdatesBtn_Click(sender, e);
    }

    private async void CheckUpdatesBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_isUpdating) return;
        CheckUpdatesBtn.IsEnabled = false;
        CheckUpdatesBtn.Content = "Checking...";
        if (CompactUpdateBtn != null)
        {
            CompactUpdateBtn.IsEnabled = false;
            CompactUpdateBtn.Content = "…";
        }
        try
        {
            // Unified 1-click update check: IR Geo rules + Xray/tun2socks cores + XGate app!
            var geoTask = GeoDataManager.RefreshAsync();
            var coreTask = CoreUpdater.CheckAndUpdateAllAsync(_engine.AssetDir, _engine.Log);
            var appTask = UpdateChecker.CheckForUpdateAsync();
            await Task.WhenAll(geoTask, coreTask, appTask);

            var (_, geoMsg) = await geoTask;
            var coreRes = await coreTask;
            var upd = await appTask;
            RefreshCoreGeoBadge();
            ApplyPendingUpdateVisuals(upd);

            if (upd != null)
            {
                var sizeMb = upd.HasPatch
                    ? $"{Math.Max(0.1, upd.PatchSizeBytes / 1048576.0):F1} MB in-app delta patch"
                    : $"{Math.Max(1.0, upd.SizeBytes / 1048576.0):F1} MB full installer";
                var installNow = DarkDialog.Show(
                    $"App: XGate v{upd.Version} is available ({sizeMb}, ECDSA P-256 verified)\nCores: {coreRes.Summary}\nIR Geo: {geoMsg}\n\nDownload, install, and restart XGate now?",
                    $"Update Ready (v{upd.Version})",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);
                if (installNow == MessageBoxResult.Yes)
                {
                    await InstallPendingUpdateAsync();
                }
            }
            else
            {
                DarkDialog.Show(
                    $"App: v{UpdateChecker.CurrentVersion} is up to date\nCores: {coreRes.Summary}\nIR Geo: {geoMsg}",
                    "All Components Up to Date",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
        }
        catch (Exception ex)
        {
            DarkDialog.Show(
                $"Could not check for updates right now:\n{ex.Message}",
                "Update Check Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
        finally
        {
            CheckUpdatesBtn.IsEnabled = true;
            CheckUpdatesBtn.Content = "Check Updates";
            if (CompactUpdateBtn != null)
            {
                CompactUpdateBtn.IsEnabled = true;
                if (!_isUpdating) ApplyPendingUpdateVisuals(_pendingUpdate);
            }
        }
    }

    private async void InstallUpdateBtn_Click(object sender, RoutedEventArgs e) => await InstallPendingUpdateAsync();

    private async Task InstallPendingUpdateAsync()
    {
        if (_pendingUpdate == null || _isUpdating) return;
        _isUpdating = true;
        InstallUpdateBtn.IsEnabled = false;
        if (CompactUpdateBtn != null) CompactUpdateBtn.IsEnabled = false;

        void SetProgressLabel(string text)
        {
            InstallUpdateBtn.Content = text;
            if (CompactUpdateBtn != null) CompactUpdateBtn.Content = text;
        }

        var progress = new Progress<double>(p =>
            Dispatcher.Invoke(() => SetProgressLabel($"{p * 100:F0}%")));
        try
        {
            if (_pendingUpdate.HasPatch)
            {
                SetProgressLabel("Downloading...");
                var payloadDir = await UpdateChecker.DownloadAndStagePatchAsync(_pendingUpdate, progress);
                SetProgressLabel("Applying...");
                if (_engine.IsConnected) await DisconnectAsync();
                UpdateChecker.LaunchSelfPatchAndRestart(payloadDir, _pendingUpdate.Version);
            }
            else
            {
                SetProgressLabel("Downloading...");
                var exePath = await UpdateChecker.DownloadAndVerifyInstallerAsync(_pendingUpdate, progress);
                SetProgressLabel("Launching...");
                if (_engine.IsConnected) await DisconnectAsync();
                UpdateChecker.LaunchInstaller(exePath);
            }
            _reallyExiting = true;
            if (_trayIcon != null) _trayIcon.Visible = false;
            _engine.Dispose();
            System.Windows.Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            ApplyPendingUpdateVisuals(_pendingUpdate);
            InstallUpdateBtn.IsEnabled = true;
            if (CompactUpdateBtn != null) CompactUpdateBtn.IsEnabled = true;
            DarkDialog.Show(
                $"Update download failed:\n{ex.Message}",
                "Update Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        finally
        {
            _isUpdating = false;
        }
    }
}

internal sealed class DarkTrayColorTable : System.Windows.Forms.ProfessionalColorTable
{
    private static readonly System.Drawing.Color Bg = System.Drawing.Color.FromArgb(0x13, 0x15, 0x1B);
    private static readonly System.Drawing.Color Hover = System.Drawing.Color.FromArgb(0x22, 0x26, 0x32);
    private static readonly System.Drawing.Color BorderCol = System.Drawing.Color.FromArgb(0x2B, 0x2F, 0x3A);
    public override System.Drawing.Color ToolStripDropDownBackground => Bg;
    public override System.Drawing.Color MenuBorder => BorderCol;
    public override System.Drawing.Color MenuItemBorder => BorderCol;
    public override System.Drawing.Color MenuItemSelected => Hover;
    public override System.Drawing.Color MenuItemSelectedGradientBegin => Hover;
    public override System.Drawing.Color MenuItemSelectedGradientEnd => Hover;
    public override System.Drawing.Color ImageMarginGradientBegin => Bg;
    public override System.Drawing.Color ImageMarginGradientMiddle => Bg;
    public override System.Drawing.Color ImageMarginGradientEnd => Bg;
    public override System.Drawing.Color SeparatorDark => BorderCol;
    public override System.Drawing.Color SeparatorLight => Bg;
}