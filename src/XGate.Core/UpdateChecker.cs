using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

namespace XGate.Core;

public sealed class WindowsUpdateManifest
{
    public string Version { get; set; } = "";
    public string DownloadUrl { get; set; } = "";
    public long SizeBytes { get; set; }
    public string Sha256 { get; set; } = "";
    // Tiny delta self-update zip (~1 MB: only XGate.* app files, no 80 MB .NET runtime reinstall!)
    public string PatchUrl { get; set; } = "";
    public long PatchSizeBytes { get; set; }
    public string PatchSha256 { get; set; } = "";
    public string Changelog { get; set; } = "";

    public bool HasPatch =>
        !string.IsNullOrWhiteSpace(PatchUrl) &&
        PatchUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
        !string.IsNullOrWhiteSpace(PatchSha256);
}

public static class UpdateChecker
{
    public static string CurrentVersion { get; } = ResolveAssemblyVersion();
    public const string ManifestUrl = "https://github.com/AliSalehiH2/XGate/releases/latest/download/version.json";
    public const string DownloadPageUrl = "https://github.com/AliSalehiH2/XGate/releases/latest";

    private static string ResolveAssemblyVersion()
    {
        var asm = Assembly.GetEntryAssembly() ?? typeof(UpdateChecker).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
            return info.Split('+')[0].Trim();
        var ver = asm.GetName().Version;
        return ver != null ? $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}" : "1.6.0";
    }

    private static HttpClient CreateDirectClient(TimeSpan timeout) =>
        CoreHttp.CreateDirectClient(timeout, "XGate-Windows", CurrentVersion);

    private static readonly JsonSerializerOptions CaseInsensitiveJson = new() { PropertyNameCaseInsensitive = true };

    public static async Task<WindowsUpdateManifest?> CheckForUpdateAsync(CancellationToken ct = default)
    {
        using var http = CreateDirectClient(TimeSpan.FromSeconds(12));
        using var resp = await http.GetAsync(ManifestUrl, ct);
        if (!resp.IsSuccessStatusCode) return null;

        var json = await resp.Content.ReadAsStringAsync(ct);
        var manifest = JsonSerializer.Deserialize<WindowsUpdateManifest>(json, CaseInsensitiveJson);
        if (manifest == null || string.IsNullOrWhiteSpace(manifest.Version)) return null;

        return IsNewer(manifest.Version, CurrentVersion) ? manifest : null;
    }

    /// <summary>
    /// Downloads &amp; verifies the tiny in-app delta patch zip (~1 MB) and extracts it to staging.
    /// Falls back to full installer only if manifest has no PatchUrl.
    /// </summary>
    public static async Task<string> DownloadAndStagePatchAsync(
        WindowsUpdateManifest manifest,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        if (!manifest.HasPatch)
            throw new InvalidOperationException("Manifest does not include an in-app patch package.");

        var stageRoot = CoreUpdater.EnsureAdminOnlyDirectory(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XGate", "patch_stage"));
        var payloadDir = Path.Combine(stageRoot, "payload");
        if (Directory.Exists(payloadDir))
        {
            try { Directory.Delete(payloadDir, recursive: true); } catch { }
        }
        Directory.CreateDirectory(payloadDir);
        var zipPath = Path.Combine(stageRoot, $"XGate-Patch-{SanitizeFileSegment(manifest.Version)}.zip");

        await DownloadFileVerifiedAsync(manifest.PatchUrl, manifest.PatchSizeBytes, manifest.PatchSha256, zipPath, progress, ct);
        ZipFile.ExtractToDirectory(zipPath, payloadDir, overwriteFiles: true);
        try { File.Delete(zipPath); } catch { }

        if (!File.Exists(Path.Combine(payloadDir, "XGate.exe")) ||
            !File.Exists(Path.Combine(payloadDir, "XGate.dll")) ||
            !File.Exists(Path.Combine(payloadDir, "XGate.Core.dll")))
        {
            throw new InvalidDataException("Delta patch archive is missing required XGate assemblies.");
        }

        return payloadDir;
    }

    /// <summary>
    /// Launches a detached elevated self-swapper that waits for XGate to exit, backs up overwritten files
    /// to .prev, copies the new assemblies into AppContext.BaseDirectory (auto-rollback on error),
    /// updates Windows DisplayVersion, and relaunches XGate.exe in ~2 seconds.
    /// </summary>
    public static void LaunchSelfPatchAndRestart(string payloadDir, string newVersion)
    {
        var appDir = AppContext.BaseDirectory.TrimEnd('\\');
        var pid = Environment.ProcessId;
        var scriptPath = Path.Combine(Path.GetDirectoryName(payloadDir)!, "apply-patch.ps1");
        var escApp = appDir.Replace("'", "''");
        var escPay = payloadDir.Replace("'", "''");
        var escVer = newVersion.Replace("'", "''");

        var script = $@"
$ErrorActionPreference = 'Stop'
$targetPid = {pid}
$appDir = '{escApp}'
$payload = '{escPay}'
$backup = Join-Path $appDir '.prev'
$newVer = '{escVer}'

for ($i = 0; $i -lt 40; $i++) {{
  if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {{ break }}
  Start-Sleep -Milliseconds 250
}}
Start-Sleep -Milliseconds 400
Get-Process -Name 'XGate' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

try {{
  if (Test-Path $backup) {{ Remove-Item $backup -Recurse -Force }}
  New-Item -ItemType Directory -Path $backup -Force | Out-Null
  Get-ChildItem -Path $payload -File | ForEach-Object {{
    $dest = Join-Path $appDir $_.Name
    if (Test-Path $dest) {{ Copy-Item $dest (Join-Path $backup $_.Name) -Force }}
  }}
  Get-ChildItem -Path $payload -File | ForEach-Object {{
    Copy-Item $_.FullName (Join-Path $appDir $_.Name) -Force
  }}
  $uninst = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{{9A6B2D3C-4E5F-4A8B-8C1D-3E9F0123B002}}_is1'
  if (Test-Path $uninst) {{ Set-ItemProperty -Path $uninst -Name 'DisplayVersion' -Value $newVer -ErrorAction SilentlyContinue }}
}} catch {{
  if (Test-Path $backup) {{
    Get-ChildItem -Path $backup -File | ForEach-Object {{
      Copy-Item $_.FullName (Join-Path $appDir $_.Name) -Force -ErrorAction SilentlyContinue
    }}
  }}
}} finally {{
  Start-Process -FilePath (Join-Path $appDir 'XGate.exe') -WorkingDirectory $appDir
  Start-Sleep -Seconds 2
  Remove-Item (Split-Path $payload -Parent) -Recurse -Force -ErrorAction SilentlyContinue
}}
";
        File.WriteAllText(scriptPath, script);

        Process.Start(new ProcessStartInfo
        {
            FileName = SystemTools.PowerShellExe,
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden
        });
    }

    public static async Task<string> DownloadAndVerifyInstallerAsync(
        WindowsUpdateManifest manifest,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(manifest.DownloadUrl) || !manifest.DownloadUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Invalid HTTPS update download URL.");

        // Stage full installer inside ACL+Owner-locked ProgramData\XGate\updates (never world-writable %TEMP%!)
        var updateDir = WindowsNetworkCleaner.IsAdministrator()
            ? CoreUpdater.EnsureAdminOnlyDirectory(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XGate", "updates"))
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XGate", "updates");
        Directory.CreateDirectory(updateDir);
        var fileName = $"XGate-Setup-{SanitizeFileSegment(manifest.Version)}.exe";
        var destPath = Path.Combine(updateDir, fileName);

        await DownloadFileVerifiedAsync(manifest.DownloadUrl, manifest.SizeBytes, manifest.Sha256, destPath, progress, ct);
        return destPath;
    }

    private static async Task DownloadFileVerifiedAsync(
        string url,
        long fallbackTotalBytes,
        string expectedSha256,
        string destPath,
        IProgress<double>? progress,
        CancellationToken ct)
    {
        using var http = CreateDirectClient(TimeSpan.FromMinutes(10));
        using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();

        var total = resp.Content.Headers.ContentLength ?? fallbackTotalBytes;
        await using (var src = await resp.Content.ReadAsStreamAsync(ct))
        await using (var dst = File.Create(destPath))
        {
            var buffer = new byte[81920];
            long readTotal = 0;
            int read;
            while ((read = await src.ReadAsync(buffer, ct)) > 0)
            {
                await dst.WriteAsync(buffer.AsMemory(0, read), ct);
                readTotal += read;
                if (total > 0) progress?.Report(Math.Clamp((double)readTotal / total, 0.0, 1.0));
            }
        }

        if (!string.IsNullOrWhiteSpace(expectedSha256))
        {
            await using var fs = File.OpenRead(destPath);
            var actualHash = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
            if (!string.Equals(actualHash, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(destPath); } catch { }
                throw new InvalidDataException($"SHA-256 verification failed! Expected {expectedSha256}, got {actualHash}.");
            }
        }
    }

    public static void LaunchInstaller(string exePath)
    {
        Process.Start(new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = true,
            Verb = "runas"
        });
    }

    public static bool IsNewer(string candidate, string current)
    {
        if (Version.TryParse(CleanVer(candidate), out var c) && Version.TryParse(CleanVer(current), out var cur))
            return c > cur;
        return false;
    }

    private static string CleanVer(string v) => v.Trim().TrimStart('v', 'V').Split('-')[0];

    private static string SanitizeFileSegment(string s)
    {
        var invalid = Path.GetInvalidFileNameChars();
        return new string(s.Trim().Where(ch => !invalid.Contains(ch)).ToArray());
    }
}
