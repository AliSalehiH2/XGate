namespace XGate.Core;

/// <summary>
/// Resolves trusted Windows system executables strictly from %SystemRoot%\System32
/// to prevent PATH hijacking (Sonar S4036) when executing commands as Administrator.
/// </summary>
public static class SystemTools
{
    public static string NetshExe => Path.Combine(Environment.SystemDirectory, "netsh.exe");
    public static string RouteExe => Path.Combine(Environment.SystemDirectory, "route.exe");
    public static string IpconfigExe => Path.Combine(Environment.SystemDirectory, "ipconfig.exe");
    public static string PowerShellExe => Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    public static string Resolve(string exe)
    {
        if (Path.IsPathRooted(exe)) return exe;
        return exe.ToLowerInvariant() switch
        {
            "netsh" or "netsh.exe" => NetshExe,
            "route" or "route.exe" => RouteExe,
            "ipconfig" or "ipconfig.exe" => IpconfigExe,
            "powershell" or "powershell.exe" => PowerShellExe,
            _ => Path.Combine(Environment.SystemDirectory, exe)
        };
    }
}
