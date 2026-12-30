using System.Windows;
using XGate.Core;

namespace XGate.App;

public partial class App : System.Windows.Application
{
    private static Mutex? _singleInstanceMutex;

    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args.Any(a => string.Equals(a, "--cleanup-uninstall", StringComparison.OrdinalIgnoreCase)))
        {
            bool cleanOk = WindowsNetworkCleaner.CleanupAllOnUninstall();
            Shutdown(cleanOk ? 0 : 1);
            return;
        }

        _singleInstanceMutex = new Mutex(true, @"Global\XGate-Windows-SingleInstance", out bool isNew);
        if (!isNew)
        {
            System.Windows.MessageBox.Show("XGate is already running (check the system tray).", "XGate", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown(0);
            return;
        }
        // Strip any inherited HTTP_PROXY/HTTPS_PROXY/ALL_PROXY before any UI or HTTP call runs
        WindowsNetworkCleaner.StripProcessProxyEnvironment();
        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _singleInstanceMutex?.ReleaseMutex(); } catch { }
        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }
}
