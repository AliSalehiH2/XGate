using System.Net.Http.Headers;
using System.Net.Security;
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

    public static string LocalGeoDir
    {
        get
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XGate", "geo");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    private static string MetaPath => Path.Combine(LocalGeoDir, "meta.json");

    /// <summary>
    /// Returns the directory containing the newest valid geoip.dat + geosite.dat pair
    /// (prefers %LOCALAPPDATA%\XGate\geo when downloaded and at least as fresh as bundled assets).
    /// </summary>
    public static string ResolveActiveGeoDir(string bundledAssetDir)
    {
        try
        {
            var localDir = LocalGeoDir;
            var localIp = Path.Combine(localDir, "geoip.dat");
            var localSite = Path.Combine(localDir, "geosite.dat");
            if (IsValidPair(localIp, localSite))
            {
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
    /// Downloads latest Chocolate4U Iran geoip-lite.dat &amp; geosite-lite.dat, verifies SHA-256 checksums,
    /// and atomically updates %LOCALAPPDATA%\XGate\geo so Xray always has fresh Iran IP/CDN/domain coverage.
    /// </summary>
    public static async Task<(bool Updated, string Message)> RefreshAsync(CancellationToken ct = default)
    {
        if (!await RefreshLock.WaitAsync(0, ct))
            return (false, "Iran geo update already in progress.");

        var meta = LoadMeta();
        meta.LastAttemptUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        SaveMeta(meta);

        var dir = LocalGeoDir;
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

    private static async Task<string> DownloadAndVerifyAsync(
        HttpClient http,
        string dataUrl,
        string shaUrl,
        string dstTmp,
        long minBytes,
        CancellationToken ct)
    {
        var shaText = (await http.GetStringAsync(shaUrl, ct)).Trim();
        var expectedSha = shaText.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.ToLowerInvariant() ?? "";
        if (expectedSha.Length != 64 || !expectedSha.All(Uri.IsHexDigit))
            throw new InvalidDataException($"Invalid SHA-256 manifest from {shaUrl}");

        using var resp = await http.GetAsync(dataUrl, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();

        await using (var src = await resp.Content.ReadAsStreamAsync(ct))
        await using (var dst = File.Create(dstTmp))
        {
            await src.CopyToAsync(dst, ct);
        }

        if (new FileInfo(dstTmp).Length < minBytes)
            throw new InvalidDataException($"Downloaded file too small: {dataUrl}");

        await using var fs = File.OpenRead(dstTmp);
        var actualSha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
        if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"SHA-256 mismatch for {Path.GetFileName(dataUrl)}");

        return actualSha;
    }

    private static HttpClient CreateDirectHttp(TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            Proxy = null,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AllowAutoRedirect = true,
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            }
        };
        var http = new HttpClient(handler) { Timeout = timeout };
        http.DefaultRequestHeaders.UserAgent.Clear();
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("XGate-Windows", UpdateChecker.CurrentVersion));
        return http;
    }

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

    private static void SaveMeta(GeoMeta meta)
    {
        try
        {
            File.WriteAllText(MetaPath, JsonSerializer.Serialize(meta, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { }
    }

    private static void SafeDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }
}
