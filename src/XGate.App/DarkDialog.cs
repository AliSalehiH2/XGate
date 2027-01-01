using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Application = System.Windows.Application;
using Brush = System.Windows.Media.Brush;
using Brushes = System.Windows.Media.Brushes;
using Button = System.Windows.Controls.Button;
using Color = System.Windows.Media.Color;
using Control = System.Windows.Controls.Control;
using Cursors = System.Windows.Input.Cursors;
using HorizontalAlignment = System.Windows.HorizontalAlignment;
using Orientation = System.Windows.Controls.Orientation;
using TextBox = System.Windows.Controls.TextBox;

namespace XGate.App;

/// <summary>
/// Obsidian-dark replacement for Win32 MessageBox.Show so popups are never pure white
/// and remain crisp and readable over the dark UI.
/// </summary>
public static class DarkDialog
{
    private static readonly SolidColorBrush BgSurface = Freeze(new SolidColorBrush(Color.FromRgb(0x13, 0x15, 0x1B)));
    private static readonly SolidColorBrush BgElevated = Freeze(new SolidColorBrush(Color.FromRgb(0x1E, 0x22, 0x2C)));
    private static readonly SolidColorBrush BorderBrushCol = Freeze(new SolidColorBrush(Color.FromArgb(0x30, 0xFF, 0xFF, 0xFF)));
    private static readonly SolidColorBrush TextPrimary = Freeze(new SolidColorBrush(Color.FromRgb(0xEE, 0xEC, 0xE6)));
    private static readonly SolidColorBrush TextSecondary = Freeze(new SolidColorBrush(Color.FromRgb(0xB8, 0xBE, 0xCA)));
    private static readonly SolidColorBrush AccentGreen = Freeze(new SolidColorBrush(Color.FromRgb(0x10, 0xA8, 0x6E)));
    private static readonly SolidColorBrush AccentAmber = Freeze(new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)));
    private static readonly SolidColorBrush AccentRed = Freeze(new SolidColorBrush(Color.FromRgb(0xD9, 0x4A, 0x58)));
    private static readonly SolidColorBrush AccentBlue = Freeze(new SolidColorBrush(Color.FromRgb(0x60, 0xA5, 0xFA)));
    private static readonly SolidColorBrush DarkInk = Freeze(new SolidColorBrush(Color.FromRgb(0x0A, 0x0B, 0x0E)));

    private static T Freeze<T>(T freezable) where T : Freezable
    {
        if (freezable.CanFreeze) freezable.Freeze();
        return freezable;
    }

    public static MessageBoxResult Show(
        string message,
        string title = "XGate",
        MessageBoxButton buttons = MessageBoxButton.OK,
        MessageBoxImage icon = MessageBoxImage.None,
        Window? owner = null,
        string? primaryText = null,
        string? secondaryText = null,
        string? cancelText = null)
    {
        var result = buttons is MessageBoxButton.YesNo or MessageBoxButton.YesNoCancel
            ? MessageBoxResult.No
            : (buttons == MessageBoxButton.OKCancel ? MessageBoxResult.Cancel : MessageBoxResult.OK);

        var activeOwner = owner ?? TryGetActiveOwner();

        var (accent, glyph) = icon switch
        {
            MessageBoxImage.Warning => (AccentAmber, "⚠"),
            MessageBoxImage.Error => (AccentRed, "✕"),
            MessageBoxImage.Question => (AccentGreen, "?"),
            MessageBoxImage.Information => (AccentBlue, "ℹ"),
            _ => (AccentGreen, "◆")
        };

        var win = new Window
        {
            Title = title,
            Width = 440,
            SizeToContent = SizeToContent.Height,
            MaxHeight = 560,
            WindowStyle = WindowStyle.None,
            AllowsTransparency = true,
            Background = Brushes.Transparent,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = false,
            Topmost = activeOwner == null,
            WindowStartupLocation = activeOwner != null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen
        };
        if (activeOwner != null) win.Owner = activeOwner;

        var outer = new Border
        {
            Background = BgSurface,
            BorderBrush = BorderBrushCol,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(20, 18, 20, 16),
            Margin = new Thickness(12),
            Effect = new System.Windows.Media.Effects.DropShadowEffect
            {
                Color = Colors.Black,
                BlurRadius = 24,
                ShadowDepth = 6,
                Opacity = 0.65
            }
        };

        var root = new StackPanel();

        // Header bar (draggable)
        var header = new Grid { Margin = new Thickness(0, 0, 0, 12), Background = Brushes.Transparent };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.MouseLeftButtonDown += (_, e) => { if (e.LeftButton == MouseButtonState.Pressed) win.DragMove(); };

        var iconBadge = new Border
        {
            Width = 28,
            Height = 28,
            CornerRadius = new CornerRadius(8),
            Background = new SolidColorBrush(Color.FromArgb(0x28, accent.Color.R, accent.Color.G, accent.Color.B)),
            Margin = new Thickness(0, 0, 10, 0),
            Child = new TextBlock
            {
                Text = glyph,
                Foreground = accent,
                FontSize = 14,
                FontWeight = FontWeights.Bold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            }
        };
        header.Children.Add(iconBadge);

        var titleBlock = new TextBlock
        {
            Text = title,
            Foreground = TextPrimary,
            FontSize = 14.5,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        Grid.SetColumn(titleBlock, 1);
        header.Children.Add(titleBlock);

        var closeBtn = MakeButton("✕", Brushes.Transparent, TextSecondary, 28, 26, () =>
        {
            result = buttons is MessageBoxButton.YesNo or MessageBoxButton.YesNoCancel
                ? MessageBoxResult.No
                : (buttons == MessageBoxButton.OKCancel ? MessageBoxResult.Cancel : MessageBoxResult.OK);
            win.DialogResult = false;
        });
        Grid.SetColumn(closeBtn, 2);
        header.Children.Add(closeBtn);
        root.Children.Add(header);

        // Scrollable readable body
        var scroll = new ScrollViewer
        {
            MaxHeight = 360,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Margin = new Thickness(0, 0, 0, 18)
        };
        scroll.Content = new TextBox
        {
            Text = message,
            Foreground = TextSecondary,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12.8,
            CaretBrush = Brushes.Transparent,
            Cursor = Cursors.Arrow
        };
        root.Children.Add(scroll);

        // Action buttons
        var btnRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right
        };

        void AddBtn(string label, bool isPrimary, SolidColorBrush? primaryBg, MessageBoxResult r, bool dialogOk)
        {
            var bg = isPrimary ? (primaryBg ?? AccentGreen) : BgElevated;
            var fg = isPrimary ? DarkInk : TextPrimary;
            var b = MakeButton(label, bg, fg, double.NaN, 32, () =>
            {
                result = r;
                win.DialogResult = dialogOk;
            });
            b.MinWidth = 84;
            b.Padding = new Thickness(14, 0, 14, 0);
            b.Margin = new Thickness(8, 0, 0, 0);
            b.IsDefault = isPrimary;
            b.IsCancel = !isPrimary && buttons != MessageBoxButton.OK;
            btnRow.Children.Add(b);
        }

        var primaryAccent = icon == MessageBoxImage.Warning ? AccentAmber
            : icon == MessageBoxImage.Error ? AccentRed
            : AccentGreen;

        switch (buttons)
        {
            case MessageBoxButton.YesNo:
                AddBtn(secondaryText ?? "No", false, null, MessageBoxResult.No, false);
                AddBtn(primaryText ?? "Yes", true, primaryAccent, MessageBoxResult.Yes, true);
                break;
            case MessageBoxButton.OKCancel:
                AddBtn(secondaryText ?? "Cancel", false, null, MessageBoxResult.Cancel, false);
                AddBtn(primaryText ?? "OK", true, primaryAccent, MessageBoxResult.OK, true);
                break;
            case MessageBoxButton.YesNoCancel:
                AddBtn(cancelText ?? "Cancel", false, null, MessageBoxResult.Cancel, false);
                AddBtn(secondaryText ?? "No", false, null, MessageBoxResult.No, false);
                AddBtn(primaryText ?? "Yes", true, primaryAccent, MessageBoxResult.Yes, true);
                break;
            default:
                AddBtn(primaryText ?? "OK", true, primaryAccent, MessageBoxResult.OK, true);
                break;
        }

        root.Children.Add(btnRow);
        outer.Child = root;
        win.Content = outer;

        win.ShowDialog();
        return result;
    }

    private static Button MakeButton(string text, Brush bg, Brush fg, double width, double height, Action onClick)
    {
        var border = new FrameworkElementFactory(typeof(Border));
        border.Name = "Bd";
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(7));
        border.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

        var cp = new FrameworkElementFactory(typeof(ContentPresenter));
        cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        border.AppendChild(cp);

        var tpl = new ControlTemplate(typeof(Button)) { VisualTree = border };
        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(UIElement.OpacityProperty, 0.88, "Bd"));
        tpl.Triggers.Add(hover);

        var btn = new Button
        {
            Content = text,
            Background = bg,
            Foreground = fg,
            FontWeight = FontWeights.SemiBold,
            FontSize = 12.2,
            Height = height,
            BorderThickness = new Thickness(0),
            Cursor = Cursors.Hand,
            Template = tpl
        };
        if (!double.IsNaN(width)) btn.Width = width;
        btn.Click += (_, _) => onClick();
        return btn;
    }

    private static Window? TryGetActiveOwner()
    {
        var app = Application.Current;
        if (app == null) return null;
        var win = app.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive && w.IsVisible)
                  ?? app.MainWindow;
        return win is { IsLoaded: true, IsVisible: true } ? win : null;
    }
}
