using System.Security.Cryptography;
using System.Text.Json;

namespace XGate.Core;

public sealed class GeoMeta
{
    public string Source { get; set; } = "Chocolate4U/Iran-v2ray-rules";
    public long LastUpdatedUnix { get; set; }
    public long LastAttemptUnix { get; set; }
    public string GeoIpSha256 { get; set; } = "";
    public string GeoSiteSha256 { get; set; } = "";
}

public static class GeoDataManager
{
    private const long MinGeoIpBytes = 10_000;
    private const long MinGeoSiteBytes = 500_000;
    private const int DefaultMaxAgeDays = 7;

    private static readonly (string BaseUrl, string Label)[] Sources =
    [
        ("https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download", "GitHub"),
        ("https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-v2ray-rules@release", "jsDelivr")
    ];

    private static readonly SemaphoreSlim RefreshLock = new(1, 1);

    /// <summary>
    /// Admin-only ACL+Owner-locked directory (%ProgramData%\XGate\geo\) so non-elevated processes
    /// can NEVER tamper with geoip.dat / geosite.dat used by Bypass IR kernel routing.
    /// </summary>
    public static string LocalGeoDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XGate", "geo");

    private static string MetaPath => Path.Combine(LocalGeoDir, "meta.json");

    /// <summary>
    /// Returns the directory containing the newest trusted geoip.dat + geosite.dat pair.
    /// Only trusts %ProgramData%\XGate\geo when the folder is Admin-locked, both files are
    /// Admin/SYSTEM-owned (non-reparse), and both match their pinned SHA-256 hashes in meta.json.
    /// Otherwise falls back safely to the bundled Program Files assets directory.
    /// </summary>
    public static string ResolveActiveGeoDir(string bundledAssetDir)
    {
        try
        {
            var localDir = LocalGeoDir;
            if (!CoreUpdater.IsDirectoryAdminLocked(localDir))
                return bundledAssetDir;

            var localIp = Path.Combine(localDir, "geoip.dat");
            var localSite = Path.Combine(localDir, "geosite.dat");
            if (IsValidPair(localIp, localSite) &&
                CoreUpdater.IsFileTrustedAdminOwned(localIp) &&
                CoreUpdater.IsFileTrustedAdminOwned(localSite))
            {
                var meta = LoadMeta();
                if (!CoreUpdater.VerifyFileSha256(localIp, meta.GeoIpSha256) ||
                    !CoreUpdater.VerifyFileSha256(localSite, meta.GeoSiteSha256))
                {
                    return bundledAssetDir;
                }

                var bundledIp = Path.Combine(bundledAssetDir, "geoip.dat");
                if (!File.Exists(bundledIp) ||
                    File.GetLastWriteTimeUtc(localIp) >= File.GetLastWriteTimeUtc(bundledIp))
                {
                    return localDir;
                }
            }
        }
        catch { }

        return bundledAssetDir;
    }

    public static double GetActiveGeoAgeDays(string bundledAssetDir)
    {
        try
        {
            var dir = ResolveActiveGeoDir(bundledAssetDir);
            var ipPath = Path.Combine(dir, "geoip.dat");
            if (!File.Exists(ipPath)) return 9999;
            return Math.Max(0, (DateTime.UtcNow - File.GetLastWriteTimeUtc(ipPath)).TotalDays);
        }
        catch
        {
            return 9999;
        }
    }

    public static string GetActiveGeoSummary(string bundledAssetDir)
    {
        var dir = ResolveActiveGeoDir(bundledAssetDir);
        var ipPath = Path.Combine(dir, "geoip.dat");
        var sitePath = Path.Combine(dir, "geosite.dat");
        if (!IsValidPair(ipPath, sitePath)) return "Missing geo data";

        var ageDays = GetActiveGeoAgeDays(bundledAssetDir);
        var origin = string.Equals(dir, bundledAssetDir, StringComparison.OrdinalIgnoreCase) ? "bundled" : "auto-updated";
        var ipKb = new FileInfo(ipPath).Length / 1024.0;
        var siteMb = new FileInfo(sitePath).Length / (1024.0 * 1024.0);
        return $"Chocolate4U IR rules ({origin}, {ageDays:F0}d old, {ipKb:F0} KB IP + {siteMb:F1} MB domains)";
    }

    public static bool NeedsBackgroundRefresh(string bundledAssetDir, int maxAgeDays = DefaultMaxAgeDays)
    {
        if (GetActiveGeoAgeDays(bundledAssetDir) < maxAgeDays) return false;
        var meta = LoadMeta();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return now - meta.LastAttemptUnix >= 6 * 3600;
    }

    /// <summary>
    /// Downloads latest Chocolate4U Iran geoip-lite.dat &amp; geosite-lite.dat, verifies SHA-256 checksums
    /// AND CIDR sanity bounds, and atomically updates Admin-locked %ProgramData%\XGate\geo.
    /// </summary>
    public static async Task<(bool Updated, string Message)> RefreshAsync(CancellationToken ct = default)
    {
        if (!WindowsNetworkCleaner.IsAdministrator())
            return (false, "Administrator privileges are required to update protected Iran geo rules.");

        if (!await RefreshLock.WaitAsync(0, ct))
            return (false, "Iran geo update already in progress.");

        var dir = CoreUpdater.EnsureAdminOnlyDirectory(LocalGeoDir);
        var meta = LoadMeta();
        meta.LastAttemptUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        SaveMeta(meta);

        var tmpIp = Path.Combine(dir, "geoip.dat.tmp");
        var tmpSite = Path.Combine(dir, "geosite.dat.tmp");
        string? lastErr = null;

        try
        {
            using var http = CreateDirectHttp(TimeSpan.FromSeconds(45));
            foreach (var (baseUrl, label) in Sources)
            {
                try
                {
                    var ipSha = await DownloadAndVerifyAsync(http, $"{baseUrl}/geoip-lite.dat", $"{baseUrl}/geoip-lite.dat.sha256sum", tmpIp, MinGeoIpBytes, ct);
                    var siteSha = await DownloadAndVerifyAsync(http, $"{baseUrl}/geosite-lite.dat", $"{baseUrl}/geosite-lite.dat.sha256sum", tmpSite, MinGeoSiteBytes, ct);

                    // Sanity-check IR CIDRs before promoting so an upstream poisoned geoip.dat is rejected!
                    var validatedCidrs = IranRouteManager.LoadIranIpv4Cidrs(tmpIp);
                    if (validatedCidrs.Count == 0)
                        throw new InvalidDataException("Downloaded geoip-lite.dat contained no valid IR IPv4 CIDRs.");

                    // Skip write if exact same hashes are already active in LocalGeoDir
                    var dstIp = Path.Combine(dir, "geoip.dat");
                    var dstSite = Path.Combine(dir, "geosite.dat");
                    if (IsValidPair(dstIp, dstSite) &&
                        string.Equals(meta.GeoIpSha256, ipSha, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(meta.GeoSiteSha256, siteSha, StringComparison.OrdinalIgnoreCase))
                    {
                        File.SetLastWriteTimeUtc(dstIp, DateTime.UtcNow);
                        File.SetLastWriteTimeUtc(dstSite, DateTime.UtcNow);
                        meta.LastUpdatedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                        SaveMeta(meta);
                        return (true, $"Iran rules already up to date ({label}).");
                    }

                    File.Move(tmpIp, dstIp, overwrite: true);
                    File.Move(tmpSite, dstSite, overwrite: true);
                    File.SetLastWriteTimeUtc(dstIp, DateTime.UtcNow);
                    File.SetLastWriteTimeUtc(dstSite, DateTime.UtcNow);

                    meta.Source = $"Chocolate4U/Iran-v2ray-rules ({label})";
                    meta.LastUpdatedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    meta.GeoIpSha256 = ipSha;
                    meta.GeoSiteSha256 = siteSha;
                    SaveMeta(meta);

                    return (true, $"Updated Iran geo rules from {label} (SHA-256 verified). Reconnect if currently in Bypass IR.");
                }
                catch (Exception ex)
                {
                    lastErr = $"{label}: {ex.Message}";
                    SafeDelete(tmpIp);
                    SafeDelete(tmpSite);
                }
            }
            return (false, $"Could not update Iran rules ({lastErr ?? "no reachable mirror"}). Keeping existing rules.");
        }
        finally
        {
            SafeDelete(tmpIp);
            SafeDelete(tmpSite);
            RefreshLock.Release();
        }
    }

    private static bool IsValidPair(string ipPath, string sitePath)
    {
        try
        {
            return File.Exists(ipPath) && File.Exists(sitePath) &&
                   new FileInfo(ipPath).Length >= MinGeoIpBytes &&
                   new FileInfo(sitePath).Length >= MinGeoSiteBytes;
        }
        catch
        {
            return false;
        }
    }

    private const long MaxShaBytes = 64 * 1024;
    private const long MaxGeoFileBytes = 50 * 1024 * 1024;

    private static async Task<string> DownloadAndVerifyAsync(
        HttpClient http,
        string dataUrl,
        string shaUrl,
        string dstTmp,
        long minBytes,
        CancellationToken ct)
    {
        using var shaResp = await CoreHttp.SendWithValidatedRedirectsAsync(http, new Uri(shaUrl), ct: ct);
        shaResp.EnsureSuccessStatusCode();
        var shaText = (await CoreHttp.ReadBoundedStringAsync(shaResp.Content, MaxShaBytes, ct)).Trim();
        var expectedSha = shaText.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.ToLowerInvariant() ?? "";
        if (expectedSha.Length != 64 || !expectedSha.All(Uri.IsHexDigit))
            throw new InvalidDataException($"Invalid SHA-256 manifest from {shaUrl}");

        using var resp = await CoreHttp.SendWithValidatedRedirectsAsync(http, new Uri(dataUrl), ct: ct);
        resp.EnsureSuccessStatusCode();

        try
        {
            await CoreHttp.CopyToFileBoundedAsync(resp.Content, dstTmp, MaxGeoFileBytes, ct: ct);
        }
        catch
        {
            SafeDelete(dstTmp);
            throw;
        }

        if (new FileInfo(dstTmp).Length < minBytes)
            throw new InvalidDataException($"Downloaded file too small: {dataUrl}");

        await using var fs = File.OpenRead(dstTmp);
        var actualSha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
        if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"SHA-256 mismatch for {Path.GetFileName(dataUrl)}");

        return actualSha;
    }

    private static HttpClient CreateDirectHttp(TimeSpan timeout) =>
        CoreHttp.CreateDirectClient(timeout, "XGate-Windows", UpdateChecker.CurrentVersion, allowAutoRedirect: false);

    private static GeoMeta LoadMeta()
    {
        try
        {
            if (File.Exists(MetaPath))
                return JsonSerializer.Deserialize<GeoMeta>(File.ReadAllText(MetaPath)) ?? new GeoMeta();
        }
        catch { }
        return new GeoMeta();
    }

    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    private static void SaveMeta(GeoMeta meta)
    {
        try
        {
            File.WriteAllText(MetaPath, JsonSerializer.Serialize(meta, IndentedJson));
        }
        catch { }
    }

    private static void SafeDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }
}
