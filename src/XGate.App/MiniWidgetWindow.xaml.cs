using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace XGate.App;

public partial class MiniWidgetWindow : Window
{
    private readonly Action _openCompact;
    private readonly Action _openFull;
    private readonly Action _toggleConnect;
    private readonly Action _syncSub;
    private readonly Action _onHide;

    private System.Windows.Point _downScreenPos;
    private bool _dragged;
    private string _lastState = "";
    private bool _haloAnimRunning;
    private bool _connectAnimRunning;

    public MiniWidgetWindow(
        Action openCompact,
        Action openFull,
        Action toggleConnect,
        Action syncSub,
        Action onHide)
    {
        InitializeComponent();
        _openCompact = openCompact;
        _openFull = openFull;
        _toggleConnect = toggleConnect;
        _syncSub = syncSub;
        _onHide = onHide;

        var wa = SystemParameters.WorkArea;
        Left = wa.Right - Width - 26.0;
        Top = wa.Bottom - Height - 32.0;
    }

    public void UpdateState(string state, string tooltip, string statusLabel, bool isConnected)
    {
        WidgetRoot.ToolTip = tooltip;
        StatusMenuHeader.Header = statusLabel;
        ToggleMenuItem.Header = isConnected ? "Disconnect" : "Connect";

        System.Windows.Media.Color accent = state switch
        {
            "connected" => System.Windows.Media.Color.FromRgb(56, 204, 146),
            "unverified" or "connecting" or "disconnecting" => System.Windows.Media.Color.FromRgb(245, 158, 11),
            "kslocked" => System.Windows.Media.Color.FromRgb(239, 68, 68),
            _ => System.Windows.Media.Color.FromRgb(120, 128, 145)
        };

        MiniGlowColor.Color = accent;
        var dotBrush = new SolidColorBrush(accent);
        dotBrush.Freeze();
        MiniStateDot.Fill = dotBrush;

        if (state == "idle")
        {
            var idleStroke = new SolidColorBrush(System.Windows.Media.Color.FromRgb(238, 236, 230));
            idleStroke.Freeze();
            MiniPowerIcon.Stroke = idleStroke;
        }
        else
        {
            MiniPowerIcon.Stroke = dotBrush;
        }

        if (string.Equals(_lastState, state, StringComparison.Ordinal)) return;
        _lastState = state;

        var slowSb = (Storyboard)FindResource("MiniHaloSlowStoryboard");
        var connSb = (Storyboard)FindResource("MiniConnectingStoryboard");

        if (state is "connected" or "unverified")
        {
            if (_connectAnimRunning) { connSb.Stop(this); _connectAnimRunning = false; }
            Fade(MiniGlow, 0.34, 380);
            Fade(MiniShamsa, 0.28, 420);
            Fade(MiniAstrolabe, 0.22, 420);
            Fade(MiniOuterRing, 0.96, 300);
            if (!_haloAnimRunning) { slowSb.Begin(this, true); _haloAnimRunning = true; }
        }
        else if (state == "connecting")
        {
            if (_haloAnimRunning) { slowSb.Stop(this); _haloAnimRunning = false; }
            Fade(MiniShamsa, 0.72, 260);
            Fade(MiniAstrolabe, 0.62, 260);
            Fade(MiniOuterRing, 1.0, 220);
            if (!_connectAnimRunning) { connSb.Begin(this, true); _connectAnimRunning = true; }
        }
        else
        {
            if (_connectAnimRunning) { connSb.Stop(this); _connectAnimRunning = false; }
            if (_haloAnimRunning) { slowSb.Stop(this); _haloAnimRunning = false; }
            Fade(MiniGlow, state == "kslocked" ? 0.38 : 0.12, 260);
            Fade(MiniShamsa, 0.0, 260);
            Fade(MiniAstrolabe, 0.0, 260);
            Fade(MiniOuterRing, 0.68, 260);
        }
    }

    private static void Fade(UIElement el, double to, int ms)
    {
        el.BeginAnimation(OpacityProperty, new DoubleAnimation(to, TimeSpan.FromMilliseconds(ms))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        });
    }

    private void WidgetRoot_MouseEnter(object sender, System.Windows.Input.MouseEventArgs e) => Fade(HoverBar, 1.0, 130);
    private void WidgetRoot_MouseLeave(object sender, System.Windows.Input.MouseEventArgs e) => Fade(HoverBar, 0.0, 220);

    private void HoverBtn_PreviewDown(object sender, MouseButtonEventArgs e)
    {
        // Ensure clicking a hover button executes its Click without triggering DragMove/toggle.
        e.Handled = false;
    }

    private void Widget_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left) return;
        if (IsInsideButton(e.OriginalSource as DependencyObject)) return;
        _downScreenPos = PointToScreen(e.GetPosition(this));
        _dragged = false;
        try
        {
            DragMove();
            var moved = (PointToScreen(e.GetPosition(this)) - _downScreenPos).Length;
            _dragged = moved > 4.0;
        }
        catch (InvalidOperationException)
        {
            // Mouse released before DragMove started — treat as click.
        }

        if (!_dragged)
            _toggleConnect();
    }

    private static bool IsInsideButton(DependencyObject? source)
    {
        while (source != null)
        {
            if (source is System.Windows.Controls.Button) return true;
            if (source is not Visual && source is not System.Windows.Media.Media3D.Visual3D) return false;
            source = VisualTreeHelper.GetParent(source);
        }
        return false;
    }

    private void Toggle_Click(object sender, RoutedEventArgs e) => _toggleConnect();
    private void Sync_Click(object sender, RoutedEventArgs e) => _syncSub();
    private void OpenCompact_Click(object sender, RoutedEventArgs e) => _openCompact();
    private void OpenFull_Click(object sender, RoutedEventArgs e) => _openFull();

    private void Hide_Click(object sender, RoutedEventArgs e)
    {
        Hide();
        _onHide();
    }
}
