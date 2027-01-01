using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace XGate.Core;

public sealed class CoreMeta
{
    public string XrayVersion { get; set; } = "";
    public string XraySha256 { get; set; } = "";
    public string XrayExeSha256 { get; set; } = "";
    public string Tun2SocksVersion { get; set; } = "";
    public string Tun2SocksSha256 { get; set; } = "";
    public string Tun2SocksExeSha256 { get; set; } = "";
    public long LastCheckUnix { get; set; }
    public long LastUpdatedUnix { get; set; }
}

public sealed record CoreUpdateResult(bool AnyUpdated, bool XrayUpdated, bool TunUpdated, string Summary);

/// <summary>
/// Safely updates Xray-core (xray.exe) and tun2socks (tun2socks.exe) into an Admin-only ACL-locked
/// directory (%ProgramData%\XGate\core\) so non-elevated local processes can NEVER tamper with binaries
/// executed as Administrator. Every download uses strict TLS, SHA-256 verification, exe hash pinning,
/// and smoke-testing before promotion.
/// </summary>
public static class CoreUpdater
{
    private const int DefaultCheckIntervalDays = 7;
    private const long MinXrayBytes = 5_000_000;
    private const long MinTunBytes = 1_500_000;

    private const string XrayLatestApi = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
    private const string TunLatestApi = "https://api.github.com/repos/xjasonlyu/tun2socks/releases/latest";

    private static readonly SemaphoreSlim UpdateLock = new(1, 1);

    public static string LocalCoreDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XGate", "core");

    private static string MetaPath => Path.Combine(LocalCoreDir, "meta.json");

    /// <summary>
    /// Creates (if needed) and hardens a directory (and its XGate parent under ProgramData) so:
    /// 1) Neither the directory nor its parent is a symlink/junction (ReparsePoint),
    /// 2) Owner is strictly BUILTIN\Administrators (prevents pre-creation owner WRITE_DAC hijacking),
    /// 3) ONLY Administrators and SYSTEM have write/modify rights (Users get ReadAndExecute only).
    /// </summary>
    public static string EnsureAdminOnlyDirectory(string dir)
    {
        if (!WindowsNetworkCleaner.IsAdministrator())
            throw new UnauthorizedAccessException("Administrator privileges are required to manage protected XGate core directories.");

        var programDataXGate = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XGate");
        HardenSingleAdminDirectory(programDataXGate, allowUsersRead: true);

        if (!string.Equals(Path.GetFullPath(dir).TrimEnd('\\'), Path.GetFullPath(programDataXGate).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            HardenSingleAdminDirectory(dir, allowUsersRead: !dir.EndsWith("runtime", StringComparison.OrdinalIgnoreCase));
        }

        return dir;
    }

    private static void HardenSingleAdminDirectory(string dir, bool allowUsersRead)
    {
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        bool wasPreCreatedByNonAdmin = false;
        if (Directory.Exists(dir))
        {
            var existing = new DirectoryInfo(dir);
            if ((existing.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException($"Refusing to use symlink/reparse point directory: {dir}");

            var curOwner = existing.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            wasPreCreatedByNonAdmin = curOwner != null && !IsTrustedAdminSid(curOwner);
        }
        else
        {
            Directory.CreateDirectory(dir);
        }

        var di = new DirectoryInfo(dir);
        if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException($"Refusing to use symlink/reparse point directory: {dir}");

        // Lock Owner + DACL FIRST to close any TOCTOU window before inspecting/purging untrusted contents!
        var sec = new DirectorySecurity();
        sec.SetOwner(adminSid);
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        const InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
        if (allowUsersRead)
        {
            sec.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow));
        }

        di.SetAccessControl(sec);

        // Now that non-admins can no longer write into dir, purge any non-admin-owned files or child reparse points!
        try
        {
            foreach (var entry in di.EnumerateFileSystemInfos())
            {
                bool isReparse = (entry.Attributes & FileAttributes.ReparsePoint) != 0;
                bool untrustedOwner = wasPreCreatedByNonAdmin;
                if (!untrustedOwner)
                {
                    try
                    {
                        var owner = entry is DirectoryInfo subDi
                            ? subDi.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier
                            : ((FileInfo)entry).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                        untrustedOwner = owner != null && !IsTrustedAdminSid(owner);
                    }
                    catch
                    {
                        untrustedOwner = true;
                    }
                }
                if (isReparse || untrustedOwner)
                {
                    if (entry is DirectoryInfo subDir)
                    {
                        if (isReparse) subDir.Delete(recursive: false);
                        else subDir.Delete(recursive: true);
                    }
                    else
                    {
                        SafeDelete(entry.FullName);
                    }
                }
            }
        }
        catch { }
    }

    private static bool IsTrustedAdminSid(SecurityIdentifier? sid)
    {
        if (sid == null) return false;
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var trustedInstallerSid = new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        return sid == adminSid || sid == systemSid || sid == trustedInstallerSid;
    }

    /// <summary>
    /// Verifies that the directory (and its parent under ProgramData\XGate) exists, is NOT a reparse point,
    /// is OWNED strictly by Administrators/SYSTEM/TrustedInstaller (prevents pre-creation WRITE_DAC hijack),
    /// has inheritance disabled, and grants NO Write/Modify/FullControl permissions to any non-admin principal.
    /// </summary>
    public static bool IsDirectoryAdminLocked(string dir)
    {
        if (!IsSingleDirectoryAdminLocked(dir)) return false;
        var parent = Path.GetDirectoryName(Path.GetFullPath(dir).TrimEnd('\\'));
        if (!string.IsNullOrWhiteSpace(parent) &&
            string.Equals(Path.GetFileName(parent), "XGate", StringComparison.OrdinalIgnoreCase))
        {
            if (!IsSingleDirectoryAdminLocked(parent)) return false;
        }
        return true;
    }

    private static bool IsSingleDirectoryAdminLocked(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return false;
            var di = new DirectoryInfo(dir);
            if ((di.Attributes & FileAttributes.ReparsePoint) != 0) return false;

            var sec = di.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            if (!sec.AreAccessRulesProtected) return false;

            var owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (!IsTrustedAdminSid(owner)) return false;

            const FileSystemRights dangerousWrite =
                FileSystemRights.Write |
                FileSystemRights.WriteData |
                FileSystemRights.AppendData |
                FileSystemRights.CreateFiles |
                FileSystemRights.CreateDirectories |
                FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles |
                FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership |
                FileSystemRights.Modify;

            foreach (FileSystemAccessRule rule in sec.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                var sid = (SecurityIdentifier)rule.IdentityReference;
                if (IsTrustedAdminSid(sid)) continue;
                if ((rule.FileSystemRights & dangerousWrite) != 0)
                    return false;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsFileTrustedAdminOwned(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            var fi = new FileInfo(path);
            if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            var owner = fi.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            return IsTrustedAdminSid(owner);
        }
        catch
        {
            return false;
        }
    }

    public static bool VerifyFileSha256(string path, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256) || expectedSha256.Length != 64) return false;
        try
        {
            using var fs = File.OpenRead(path);
            var actual = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            return string.Equals(actual, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Applies any staged .pending binary if unlocked (Admin + ACL-locked dir only), then returns
    /// the newest verified xray.exe path (falling back to bundled Program Files binary if untrusted).
    /// </summary>
    public static string ResolveActiveXrayExe(string bundledAssetDir)
    {
        var bundled = Path.Combine(bundledAssetDir, "xray.exe");
        var local = Path.Combine(LocalCoreDir, "xray.exe");
        var pending = Path.Combine(LocalCoreDir, "xray.exe.pending");
        if (!IsDirectoryAdminLocked(LocalCoreDir))
            return bundled;

        if (WindowsNetworkCleaner.IsAdministrator())
            TryPromotePending(pending, local);

        try
        {
            if (File.Exists(local) && new FileInfo(local).Length >= MinXrayBytes && IsFileTrustedAdminOwned(local))
            {
                var meta = LoadMeta();
                if (!VerifyFileSha256(local, meta.XrayExeSha256))
                    return bundled;

                var localVer = ParseSemVer(meta.XrayVersion) ?? ParseSemVer(ReadXrayVersion(local));
                var bundledVer = ParseSemVer(ReadXrayVersion(bundled));
                if (localVer != null && (bundledVer == null || localVer >= bundledVer))
                    return local;
            }
        }
        catch { }

        return bundled;
    }

    /// <summary>
    /// Applies any staged .pending binary if unlocked (Admin + ACL-locked dir only), then returns
    /// the newest verified tun2socks.exe path (falling back to bundled Program Files binary if untrusted).
    /// </summary>
    public static string ResolveActiveTun2SocksExe(string bundledAssetDir)
    {
        var bundled = Path.Combine(bundledAssetDir, "tun2socks.exe");
        var local = Path.Combine(LocalCoreDir, "tun2socks.exe");
        var pending = Path.Combine(LocalCoreDir, "tun2socks.exe.pending");
        if (!IsDirectoryAdminLocked(LocalCoreDir))
            return bundled;

        if (WindowsNetworkCleaner.IsAdministrator())
            TryPromotePending(pending, local);

        try
        {
            if (File.Exists(local) && new FileInfo(local).Length >= MinTunBytes && IsFileTrustedAdminOwned(local))
            {
                var meta = LoadMeta();
                if (!VerifyFileSha256(local, meta.Tun2SocksExeSha256))
                    return bundled;

                var localVer = ParseSemVer(meta.Tun2SocksVersion) ?? ParseSemVer(ReadTun2SocksVersion(local));
                var bundledVer = ParseSemVer(ReadTun2SocksVersion(bundled));
                if (localVer != null && (bundledVer == null || localVer >= bundledVer))
                    return local;
            }
        }
        catch { }

        return bundled;
    }

    public static string GetVersionsSummary(string bundledAssetDir)
    {
        var xrayPath = ResolveActiveXrayExe(bundledAssetDir);
        var tunPath = ResolveActiveTun2SocksExe(bundledAssetDir);
        var xv = ReadXrayVersion(xrayPath);
        var tv = ReadTun2SocksVersion(tunPath);
        var wv = ReadFileVersion(Path.Combine(bundledAssetDir, "wintun.dll"));
        var xOrigin = xrayPath.StartsWith(LocalCoreDir, StringComparison.OrdinalIgnoreCase) ? "updated" : "bundled";
        var tOrigin = tunPath.StartsWith(LocalCoreDir, StringComparison.OrdinalIgnoreCase) ? "updated" : "bundled";
        var pendingNote = (File.Exists(Path.Combine(LocalCoreDir, "xray.exe.pending")) ||
                           File.Exists(Path.Combine(LocalCoreDir, "tun2socks.exe.pending")))
            ? " (update pending reconnect)"
            : "";
        return $"Xray {xv} ({xOrigin}) · tun2socks {tv} ({tOrigin}) · Wintun {wv}{pendingNote}";
    }

    public static bool NeedsBackgroundCheck(int intervalDays = DefaultCheckIntervalDays)
    {
        var meta = LoadMeta();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return now - meta.LastCheckUnix >= intervalDays * 86400L;
    }

    public static async Task<CoreUpdateResult> CheckAndUpdateAllAsync(
        string bundledAssetDir,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        if (!WindowsNetworkCleaner.IsAdministrator())
            return new CoreUpdateResult(false, false, false, "Administrator rights required to update protected core binaries.");

        if (!await UpdateLock.WaitAsync(0, ct))
            return new CoreUpdateResult(false, false, false, "Core update check already running.");

        EnsureAdminOnlyDirectory(LocalCoreDir);
        var notes = new List<string>();
        bool xUpd = false;
        bool tUpd = false;
        var meta = LoadMeta();
        meta.LastCheckUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        SaveMeta(meta);

        try
        {
            using var http = CreateDirectHttp(TimeSpan.FromMinutes(3));

            try
            {
                var (updated, msg) = await UpdateXrayAsync(http, bundledAssetDir, meta, ct);
                xUpd = updated;
                notes.Add(msg);
                log?.Invoke($"[Core] {msg}");
            }
            catch (Exception ex)
            {
                var m = $"Xray check failed: {ex.Message}";
                notes.Add(m);
                log?.Invoke($"[Core] {m}");
            }

            try
            {
                var (updated, msg) = await UpdateTun2SocksAsync(http, bundledAssetDir, meta, ct);
                tUpd = updated;
                notes.Add(msg);
                log?.Invoke($"[Core] {msg}");
            }
            catch (Exception ex)
            {
                var m = $"tun2socks check failed: {ex.Message}";
                notes.Add(m);
                log?.Invoke($"[Core] {m}");
            }

            if (xUpd || tUpd)
                meta.LastUpdatedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            SaveMeta(meta);

            return new CoreUpdateResult(xUpd || tUpd, xUpd, tUpd, string.Join(" · ", notes));
        }
        finally
        {
            UpdateLock.Release();
        }
    }

    private static async Task<(bool Updated, string Message)> UpdateXrayAsync(
        HttpClient http,
        string bundledAssetDir,
        CoreMeta meta,
        CancellationToken ct)
    {
        var activePath = ResolveActiveXrayExe(bundledAssetDir);
        var currentVerStr = ReadXrayVersion(activePath);
        var currentVer = ParseSemVer(currentVerStr);

        using var doc = await FetchReleaseJsonAsync(http, XrayLatestApi, ct);
        var root = doc.RootElement;
        var tag = root.GetProperty("tag_name").GetString() ?? "";
        var latestVer = ParseSemVer(tag);
        if (latestVer == null)
            return (false, $"Xray {currentVerStr} (could not parse latest tag '{tag}')");
        if (currentVer != null && latestVer <= currentVer)
            return (false, $"Xray {currentVerStr} is up to date");

        var (zipUrl, expectedSha) = FindAssetAndSha(root, "Xray-windows-64.zip");
        if (string.IsNullOrEmpty(zipUrl))
            return (false, $"Xray {tag}: windows-64 zip missing in release");

        if (string.IsNullOrEmpty(expectedSha))
        {
            var (dgstUrl, _) = FindAssetAndSha(root, "Xray-windows-64.zip.dgst");
            if (!string.IsNullOrEmpty(dgstUrl))
            {
                var dgst = await http.GetStringAsync(dgstUrl, ct);
                var m = Regex.Match(dgst, @"SHA2-256=\s*([0-9a-fA-F]{64})", RegexOptions.None, TimeSpan.FromSeconds(1));
                if (m.Success) expectedSha = m.Groups[1].Value.ToLowerInvariant();
            }
        }
        if (expectedSha.Length != 64)
            throw new InvalidDataException($"Missing SHA-256 digest for Xray {tag}");

        var dir = LocalCoreDir;
        var zipTmp = Path.Combine(dir, "xray.zip.tmp");
        var exeTmp = Path.Combine(dir, "xray.exe.tmp");
        var testCfg = Path.Combine(dir, "xray_smoke.json");
        try
        {
            await DownloadAndVerifyZipAsync(http, zipUrl, expectedSha, zipTmp, ct);
            ExtractSingleEntry(zipTmp, "xray.exe", exeTmp, MinXrayBytes);

            // Smoke test both Shadowsocks-2022 and VLESS Reality against active Geo data before promotion!
            var geoDir = GeoDataManager.ResolveActiveGeoDir(bundledAssetDir);
            var ssNode = new ServerNode
            {
                Name = "SmokeSS",
                Protocol = ProxyProtocol.Shadowsocks,
                Host = "198.51.100.1",
                Port = 2053,
                SsMethod = "2022-blake3-aes-256-gcm",
                UuidOrPassword = Convert.ToBase64String(new byte[32])
            };
            await File.WriteAllTextAsync(testCfg, XrayConfigBuilder.BuildJson(ssNode, VpnRouteMode.BypassIran, 20999), ct);
            var (rc, outErr) = RunTool(exeTmp, $"run -test -c \"{testCfg}\"", geoDir, 10_000);
            if (rc != 0)
                throw new InvalidOperationException($"New Xray {tag} failed SS-2022 smoke-test (rc={rc}): {outErr.Trim()}");

            var vlessNode = new ServerNode
            {
                Name = "SmokeVLESS",
                Protocol = ProxyProtocol.Vless,
                Host = "198.51.100.1",
                Port = 443,
                UuidOrPassword = Guid.NewGuid().ToString(),
                Encryption = "none",
                Flow = "xtls-rprx-vision",
                Network = "tcp",
                Security = "reality",
                Sni = "www.microsoft.com",
                RealityPublicKey = Convert.ToBase64String(new byte[32]).TrimEnd('=').Replace('+', '-').Replace('/', '_')
            };
            await File.WriteAllTextAsync(testCfg, XrayConfigBuilder.BuildJson(vlessNode, VpnRouteMode.GlobalTrueVpn, 20999), ct);
            var (rc2, outErr2) = RunTool(exeTmp, $"run -test -c \"{testCfg}\"", geoDir, 10_000);
            if (rc2 != 0)
                throw new InvalidOperationException($"New Xray {tag} failed VLESS-Reality smoke-test (rc={rc2}): {outErr2.Trim()}");

            var newVer = ReadXrayVersion(exeTmp);
            var exeSha = ComputeFileSha256(exeTmp);
            bool stagedPending = PromoteExecutable(exeTmp, Path.Combine(dir, "xray.exe"), Path.Combine(dir, "xray.exe.pending"));
            meta.XrayVersion = newVer;
            meta.XraySha256 = expectedSha;
            meta.XrayExeSha256 = exeSha;
            return (true, stagedPending
                ? $"Xray {newVer} downloaded & verified (applies on next reconnect)"
                : $"Xray updated {currentVerStr} → {newVer} (SHA-256 + smoke-test OK)");
        }
        finally
        {
            SafeDelete(zipTmp);
            SafeDelete(exeTmp);
            SafeDelete(testCfg);
        }
    }

    private static async Task<(bool Updated, string Message)> UpdateTun2SocksAsync(
        HttpClient http,
        string bundledAssetDir,
        CoreMeta meta,
        CancellationToken ct)
    {
        var activePath = ResolveActiveTun2SocksExe(bundledAssetDir);
        var currentVerStr = ReadTun2SocksVersion(activePath);
        var currentVer = ParseSemVer(currentVerStr);

        using var doc = await FetchReleaseJsonAsync(http, TunLatestApi, ct);
        var root = doc.RootElement;
        var tag = root.GetProperty("tag_name").GetString() ?? "";
        var latestVer = ParseSemVer(tag);
        if (latestVer == null)
            return (false, $"tun2socks {currentVerStr} (could not parse latest tag '{tag}')");
        if (currentVer != null && latestVer <= currentVer)
            return (false, $"tun2socks {currentVerStr} is up to date");

        var (zipUrl, expectedSha) = FindAssetAndSha(root, "tun2socks-windows-amd64.zip");
        if (string.IsNullOrEmpty(zipUrl) || expectedSha.Length != 64)
            return (false, $"tun2socks {tag}: missing verified windows-amd64 zip");

        var dir = LocalCoreDir;
        var zipTmp = Path.Combine(dir, "tun2socks.zip.tmp");
        var exeTmp = Path.Combine(dir, "tun2socks.exe.tmp");
        try
        {
            await DownloadAndVerifyZipAsync(http, zipUrl, expectedSha, zipTmp, ct);
            ExtractSingleEntry(zipTmp, "tun2socks-windows-amd64.exe", exeTmp, MinTunBytes);

            var (rc, help) = RunTool(exeTmp, "--help", null, 8_000);
            if (!help.Contains("--tcp-sndbuf", StringComparison.OrdinalIgnoreCase) ||
                !help.Contains("--udp-timeout", StringComparison.OrdinalIgnoreCase) ||
                !help.Contains("--device", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"New tun2socks {tag} missing required CLI flags (rc={rc})");
            }

            var newVer = ReadTun2SocksVersion(exeTmp);
            var exeSha = ComputeFileSha256(exeTmp);
            bool stagedPending = PromoteExecutable(exeTmp, Path.Combine(dir, "tun2socks.exe"), Path.Combine(dir, "tun2socks.exe.pending"));
            meta.Tun2SocksVersion = newVer;
            meta.Tun2SocksSha256 = expectedSha;
            meta.Tun2SocksExeSha256 = exeSha;
            return (true, stagedPending
                ? $"tun2socks {newVer} downloaded & verified (applies on next reconnect)"
                : $"tun2socks updated {currentVerStr} → {newVer} (SHA-256 + flag-check OK)");
        }
        finally
        {
            SafeDelete(zipTmp);
            SafeDelete(exeTmp);
        }
    }

    private static bool PromoteExecutable(string tmpPath, string dstPath, string pendingPath)
    {
        try
        {
            File.Move(tmpPath, dstPath, overwrite: true);
            SafeDelete(pendingPath);
            return false;
        }
        catch (IOException)
        {
            // Currently running / locked on Windows — stage for swap on next Connect/Restart
            File.Move(tmpPath, pendingPath, overwrite: true);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            File.Move(tmpPath, pendingPath, overwrite: true);
            return true;
        }
    }

    private static void TryPromotePending(string pendingPath, string dstPath)
    {
        if (!File.Exists(pendingPath)) return;
        try
        {
            File.Move(pendingPath, dstPath, overwrite: true);
        }
        catch { /* still locked by active tunnel */ }
    }

    private const long MaxReleaseJsonBytes = 1024 * 1024;
    private const long MaxCoreZipBytes = 150 * 1024 * 1024;
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    private static async Task<JsonDocument> FetchReleaseJsonAsync(HttpClient http, string url, CancellationToken ct)
    {
        using var resp = await CoreHttp.SendWithValidatedRedirectsAsync(
            http,
            new Uri(url),
            requestFactory: u =>
            {
                var r = new HttpRequestMessage(HttpMethod.Get, u);
                r.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                return r;
            },
            ct: ct);
        resp.EnsureSuccessStatusCode();
        var body = await CoreHttp.ReadBoundedStringAsync(resp.Content, MaxReleaseJsonBytes, ct);
        return JsonDocument.Parse(body);
    }

    private static (string Url, string Sha256) FindAssetAndSha(JsonElement releaseRoot, string assetName)
    {
        if (!releaseRoot.TryGetProperty("assets", out var assets)) return ("", "");
        foreach (var a in assets.EnumerateArray())
        {
            var name = a.GetProperty("name").GetString() ?? "";
            if (!string.Equals(name, assetName, StringComparison.OrdinalIgnoreCase)) continue;
            var url = a.TryGetProperty("browser_download_url", out var u) ? (u.GetString() ?? "") : "";
            var sha = "";
            if (a.TryGetProperty("digest", out var d))
            {
                var ds = d.GetString() ?? "";
                if (ds.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                    sha = ds[7..].Trim().ToLowerInvariant();
            }
            return (url, sha);
        }
        return ("", "");
    }

    private static async Task DownloadAndVerifyZipAsync(HttpClient http, string url, string expectedSha, string dstZip, CancellationToken ct)
    {
        using var resp = await CoreHttp.SendWithValidatedRedirectsAsync(http, new Uri(url), ct: ct);
        resp.EnsureSuccessStatusCode();
        try
        {
            await CoreHttp.CopyToFileBoundedAsync(resp.Content, dstZip, MaxCoreZipBytes, ct: ct);
        }
        catch
        {
            SafeDelete(dstZip);
            throw;
        }

        await using var fs = File.OpenRead(dstZip);
        var actualSha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
        if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"SHA-256 mismatch for {Path.GetFileName(url)}");
    }

    private static void ExtractSingleEntry(string zipPath, string entryFileName, string dstPath, long minBytes)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        var entry = zip.Entries.FirstOrDefault(e => string.Equals(Path.GetFileName(e.FullName), entryFileName, StringComparison.OrdinalIgnoreCase))
            ?? throw new FileNotFoundException($"'{entryFileName}' not found inside archive.");
        entry.ExtractToFile(dstPath, overwrite: true);
        if (new FileInfo(dstPath).Length < minBytes)
            throw new InvalidDataException($"Extracted {entryFileName} is unexpectedly small.");
    }

    public static string ReadXrayVersion(string exePath)
    {
        if (!File.Exists(exePath)) return "missing";
        var (_, txt) = RunTool(exePath, "version", null, 4_000);
        var m = Regex.Match(txt, @"Xray\s+(\d+\.\d+\.\d+)", RegexOptions.None, TimeSpan.FromSeconds(1));
        return m.Success ? m.Groups[1].Value : "unknown";
    }

    public static string ReadTun2SocksVersion(string exePath)
    {
        if (!File.Exists(exePath)) return "missing";
        var (_, txt) = RunTool(exePath, "--version", null, 4_000);
        var m = Regex.Match(txt, @"tun2socks[- ]v?(\d+\.\d+\.\d+)", RegexOptions.None, TimeSpan.FromSeconds(1));
        return m.Success ? m.Groups[1].Value : "unknown";
    }

    private static string ReadFileVersion(string path)
    {
        try
        {
            if (!File.Exists(path)) return "missing";
            return FileVersionInfo.GetVersionInfo(path).FileVersion ?? "unknown";
        }
        catch { return "unknown"; }
    }

    private static readonly char[] SemVerSeparators = ['-', ' '];

    private static Version? ParseSemVer(string raw)
    {
        var clean = raw.Trim().TrimStart('v', 'V').Split(SemVerSeparators)[0];
        return Version.TryParse(clean, out var v) ? v : null;
    }

    private static (int ExitCode, string Output) RunTool(string exe, string args, string? geoDir, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            WindowsNetworkCleaner.StripProxyVars(psi.Environment);
            if (!string.IsNullOrWhiteSpace(geoDir))
                psi.Environment["XRAY_LOCATION_ASSET"] = geoDir;
            using var p = Process.Start(psi);
            if (p == null) return (-1, "process start failed");
            var oTask = p.StandardOutput.ReadToEndAsync();
            var eTask = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(true); } catch { }
                return (-2, "timeout");
            }
            return (p.ExitCode, (oTask.GetAwaiter().GetResult() + "\n" + eTask.GetAwaiter().GetResult()).Trim());
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    private static string ComputeFileSha256(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    private static HttpClient CreateDirectHttp(TimeSpan timeout) =>
        CoreHttp.CreateDirectClient(timeout, "XGate-Windows", UpdateChecker.CurrentVersion, allowAutoRedirect: false, connectTimeout: TimeSpan.FromSeconds(12));

    private static CoreMeta LoadMeta()
    {
        try
        {
            if (File.Exists(MetaPath))
                return JsonSerializer.Deserialize<CoreMeta>(File.ReadAllText(MetaPath)) ?? new CoreMeta();
        }
        catch { }
        return new CoreMeta();
    }

    private static void SaveMeta(CoreMeta meta)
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
