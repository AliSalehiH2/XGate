using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace XGate.Core;

public sealed class WindowsUpdateManifest
{
    public string Version { get; set; } = "";
    public string DownloadUrl { get; set; } = "";
    public long SizeBytes { get; set; }
    public string Sha256 { get; set; } = "";
    public string SetupSignature { get; set; } = "";
    // Tiny delta self-update zip (~2 MB: only XGate.* app files, no 80 MB .NET runtime reinstall!)
    public string PatchUrl { get; set; } = "";
    public long PatchSizeBytes { get; set; }
    public string PatchSha256 { get; set; } = "";
    public string PatchSignature { get; set; } = "";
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

    /// <summary>
    /// Offline-held ECDSA P-256 release signing public key pinned directly into XGate.Core.
    /// Even if the GitHub account or release server were compromised, an attacker without the
    /// offline private key cannot forge a patch or installer accepted by in-app updates.
    /// </summary>
    public const string PinnedReleasePublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiH7EnMnOIQtYcrL3jtIM1UGk8qCp
        3299F3CNEz/0POrYL8b2tfV5Z6B/+iJX+zZhwkAabCRF2T3Fp3AScBpmjA==
        -----END PUBLIC KEY-----
        """;

    public static string BuildCanonicalPayload(string artifactKind, string version, string sha256Hex, long sizeBytes) =>
        $"xgate-{artifactKind}-v1|{version.Trim()}|{sha256Hex.Trim().ToLowerInvariant()}|{sizeBytes}";

    public static bool VerifyArtifactSignature(
        string artifactKind,
        string version,
        string sha256Hex,
        long sizeBytes,
        string? base64DerSignature,
        string? publicKeyPem = null)
    {
        if (string.IsNullOrWhiteSpace(version) ||
            string.IsNullOrWhiteSpace(sha256Hex) ||
            sizeBytes <= 0 ||
            string.IsNullOrWhiteSpace(base64DerSignature))
        {
            return false;
        }

        try
        {
            var payload = Encoding.UTF8.GetBytes(BuildCanonicalPayload(artifactKind, version, sha256Hex, sizeBytes));
            var sigBytes = Convert.FromBase64String(base64DerSignature.Trim());
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem ?? PinnedReleasePublicKeyPem);
            return ecdsa.VerifyData(payload, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch
        {
            return false;
        }
    }

    private static string ResolveAssemblyVersion()
    {
        var asm = Assembly.GetEntryAssembly() ?? typeof(UpdateChecker).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
            return info.Split('+')[0].Trim();
        var ver = asm.GetName().Version;
        return ver != null ? $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}" : "1.6.0";
    }

    private const long MaxManifestBytes = 256 * 1024;
    private const long MaxPatchZipBytes = 25 * 1024 * 1024;
    private const long MaxPatchUncompressedBytes = 100 * 1024 * 1024;
    private const int MaxPatchEntries = 500;
    private const long MaxSetupExeBytes = 200 * 1024 * 1024;

    private static HttpClient CreateDirectClient(TimeSpan timeout) =>
        CoreHttp.CreateDirectClient(timeout, "XGate-Windows", CurrentVersion, allowAutoRedirect: false);

    private static readonly JsonSerializerOptions CaseInsensitiveJson = new() { PropertyNameCaseInsensitive = true };

    public static async Task<WindowsUpdateManifest?> CheckForUpdateAsync(CancellationToken ct = default)
    {
        using var http = CreateDirectClient(TimeSpan.FromSeconds(12));
        using var resp = await CoreHttp.SendWithValidatedRedirectsAsync(http, new Uri(ManifestUrl), ct: ct);
        if (!resp.IsSuccessStatusCode) return null;

        var json = await CoreHttp.ReadBoundedStringAsync(resp.Content, MaxManifestBytes, ct);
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

        var (actualSha, actualSize) = await DownloadFileVerifiedAsync(manifest.PatchUrl, manifest.PatchSizeBytes, manifest.PatchSha256, zipPath, MaxPatchZipBytes, progress, ct);
        if (!VerifyArtifactSignature("patch", manifest.Version, actualSha, actualSize, manifest.PatchSignature))
        {
            try { File.Delete(zipPath); } catch { }
            throw new CryptographicException("In-app patch failed offline ECDSA P-256 release signature verification. Refusing to apply untrusted update.");
        }
        ValidateZipSafety(zipPath, payloadDir, MaxPatchEntries, MaxPatchUncompressedBytes);
        await ZipFile.ExtractToDirectoryAsync(zipPath, payloadDir, overwriteFiles: true, ct);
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
Get-CimInstance Win32_Process -Filter ""Name='XGate.exe'"" | Where-Object {{ $_.ExecutablePath -and $_.ExecutablePath.StartsWith(($appDir + '\'), [System.StringComparison]::OrdinalIgnoreCase) }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}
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

        var (actualSha, actualSize) = await DownloadFileVerifiedAsync(manifest.DownloadUrl, manifest.SizeBytes, manifest.Sha256, destPath, MaxSetupExeBytes, progress, ct);
        if (!VerifyArtifactSignature("setup", manifest.Version, actualSha, actualSize, manifest.SetupSignature))
        {
            try { File.Delete(destPath); } catch { }
            throw new CryptographicException("Installer failed offline ECDSA P-256 release signature verification. Refusing to launch untrusted update.");
        }
        return destPath;
    }

    private static void ValidateZipSafety(string zipPath, string destDir, int maxEntries, long maxTotalBytes)
    {
        var fullDest = Path.GetFullPath(destDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        using var archive = ZipFile.OpenRead(zipPath);
        if (archive.Entries.Count > maxEntries)
            throw new InvalidDataException($"Patch archive has too many entries ({archive.Entries.Count} > {maxEntries}).");

        long totalUncompressed = 0;
        foreach (var entry in archive.Entries)
        {
            var resolved = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!resolved.StartsWith(fullDest, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"Blocked unsafe zip entry path traversal: '{entry.FullName}'.");
            totalUncompressed += Math.Max(0, entry.Length);
            if (totalUncompressed > maxTotalBytes)
                throw new InvalidDataException($"Patch archive exceeds maximum uncompressed size ({maxTotalBytes / (1024 * 1024)} MB).");
        }
    }

    private static async Task<(string Sha256, long SizeBytes)> DownloadFileVerifiedAsync(
        string url,
        long fallbackTotalBytes,
        string expectedSha256,
        string destPath,
        long maxBytes,
        IProgress<double>? progress,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256) || expectedSha256.Trim().Length != 64)
            throw new InvalidDataException("Update manifest is missing a valid 64-character SHA-256 checksum.");

        using var http = CreateDirectClient(TimeSpan.FromMinutes(10));
        using var resp = await CoreHttp.SendWithValidatedRedirectsAsync(http, new Uri(url), ct: ct);
        resp.EnsureSuccessStatusCode();

        long readTotal;
        try
        {
            readTotal = await CoreHttp.CopyToFileBoundedAsync(resp.Content, destPath, maxBytes, fallbackTotalBytes, progress, ct);
        }
        catch
        {
            try { File.Delete(destPath); } catch { }
            throw;
        }

        await using var fs = File.OpenRead(destPath);
        var actualHash = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
        if (!string.Equals(actualHash, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            try { File.Delete(destPath); } catch { }
            throw new InvalidDataException($"SHA-256 verification failed! Expected {expectedSha256}, got {actualHash}.");
        }
        return (actualHash, readTotal);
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
