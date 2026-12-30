using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;

namespace XGate.Core;

public static class SubscriptionParser
{
    public const long MaxSubscriptionBytes = 5 * 1024 * 1024; // 5 MB ceiling against resource abuse
    public const int MaxNodeCount = 2000;
    public const int MaxRedirects = 5;

    public static void ValidateRedirectTarget(Uri currentUri, Uri nextUri, bool allowInsecureHttp = false)
    {
        if (nextUri.Scheme != Uri.UriSchemeHttp && nextUri.Scheme != Uri.UriSchemeHttps)
            throw new InvalidOperationException($"Blocked redirect to unsupported URI scheme '{nextUri.Scheme}'.");

        if (!allowInsecureHttp && nextUri.Scheme == Uri.UriSchemeHttp)
            throw new InvalidOperationException(
                $"Blocked insecure HTTPS -> HTTP redirect downgrade from '{currentUri.Host}' to '{nextUri.Host}'.");
    }

    public static async Task<SubscriptionInfo> FetchAndParseAsync(
        string url,
        CancellationToken ct = default,
        bool allowInsecureHttp = false)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException("Enter a valid https:// subscription link.");
        }

        if (uri.Scheme == Uri.UriSchemeHttp && !allowInsecureHttp)
        {
            throw new InvalidOperationException(
                "Plain http:// subscription links are blocked to prevent hijacking on untrusted networks. Use https://.");
        }

        // Force 100% direct clean socket with strict OS TLS + manual redirect validation (blocks HTTPS -> HTTP downgrades)
        using var http = CoreHttp.CreateDirectClient(
            TimeSpan.FromSeconds(18), "XGate", UpdateChecker.CurrentVersion, allowAutoRedirect: false);

        Uri currentUri = uri;
        HttpResponseMessage? resp = null;
        try
        {
            for (int hop = 0; hop <= MaxRedirects; hop++)
            {
                resp?.Dispose();
                resp = await http.GetAsync(currentUri, HttpCompletionOption.ResponseHeadersRead, ct);
                int status = (int)resp.StatusCode;
                if (status is 301 or 302 or 303 or 307 or 308 && resp.Headers.Location != null)
                {
                    if (hop == MaxRedirects)
                        throw new InvalidOperationException($"Subscription exceeded maximum redirect limit ({MaxRedirects}).");
                    var nextUri = resp.Headers.Location.IsAbsoluteUri
                        ? resp.Headers.Location
                        : new Uri(currentUri, resp.Headers.Location);
                    ValidateRedirectTarget(currentUri, nextUri, allowInsecureHttp);
                    currentUri = nextUri;
                    continue;
                }
                break;
            }

            resp!.EnsureSuccessStatusCode();

            if (resp.Content.Headers.ContentLength is > MaxSubscriptionBytes)
                throw new InvalidDataException($"Subscription payload exceeds maximum allowed size ({MaxSubscriptionBytes / (1024 * 1024)} MB).");

            var body = (await ReadBoundedStringAsync(resp.Content, MaxSubscriptionBytes, ct)).Trim();

            var info = new SubscriptionInfo
            {
                Url = url.Trim(),
                LastSyncedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            };

            if (resp.Headers.TryGetValues("Subscription-Userinfo", out var uiVals))
            {
                ParseUserInfo(string.Join(";", uiVals), info);
            }

            info.Nodes = ParseSubscriptionText(body);
            if (info.Nodes.Count == 0)
                throw new InvalidOperationException("No supported VLESS, Shadowsocks, Trojan, or VMess nodes were found in this link.");

            return info;
        }
        finally
        {
            resp?.Dispose();
        }
    }

    private static async Task<string> ReadBoundedStringAsync(HttpContent content, long maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buf = new byte[16384];
        long total = 0;
        int read;
        while ((read = await stream.ReadAsync(buf, ct)) > 0)
        {
            total += read;
            if (total > maxBytes)
                throw new InvalidDataException($"Subscription payload exceeded maximum allowed size ({maxBytes / (1024 * 1024)} MB).");
            ms.Write(buf, 0, read);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static void ParseUserInfo(string header, SubscriptionInfo info)
    {
        foreach (var part in header.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var kv = part.Split('=', 2);
            if (kv.Length != 2) continue;
            if (!long.TryParse(kv[1].Trim(), out var val)) continue;
            switch (kv[0].Trim().ToLowerInvariant())
            {
                case "upload": info.UploadBytes = val; break;
                case "download": info.DownloadBytes = val; break;
                case "total": info.TotalBytes = val; break;
                case "expire": info.ExpireUnix = val; break;
            }
        }
    }

    public static List<ServerNode> ParseSubscriptionText(string raw)
    {
        var text = raw.Trim();
        if (!text.Contains("://", StringComparison.Ordinal))
        {
            var decoded = TryDecodeBase64(text);
            if (!string.IsNullOrWhiteSpace(decoded) && decoded.Contains("://", StringComparison.Ordinal))
                text = decoded;
        }

        var nodes = new List<ServerNode>();
        foreach (var line in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (nodes.Count >= MaxNodeCount) break;
            var node = TryParseUri(line);
            if (node != null) nodes.Add(node);
        }
        return nodes;
    }

    public static ServerNode? TryParseUri(string line)
    {
        line = line.Trim();
        if (line.StartsWith("vless://", StringComparison.OrdinalIgnoreCase)) return ParseVless(line);
        if (line.StartsWith("ss://", StringComparison.OrdinalIgnoreCase)) return ParseShadowsocks(line);
        if (line.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase)) return ParseTrojan(line);
        if (line.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase)) return ParseVmess(line);
        return null;
    }

    private static bool IsValidPort(int port) => port is >= 1 and <= 65535;

    private static bool TryExtractExplicitPort(string rawUri, out int port)
    {
        // Uri.TryCreate silently clamps or rejects some ports; also catch explicit :0 / >65535 before fallback
        port = 0;
        int schemeEnd = rawUri.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0) return false;
        string rest = rawUri[(schemeEnd + 3)..];
        int end = rest.IndexOfAny(['/', '?', '#']);
        string authority = end >= 0 ? rest[..end] : rest;
        int at = authority.LastIndexOf('@');
        string hostPort = at >= 0 ? authority[(at + 1)..] : authority;
        if (hostPort.StartsWith('['))
        {
            int close = hostPort.IndexOf(']');
            if (close < 0) return false;
            var after = hostPort[(close + 1)..];
            if (after.Length == 0) return false;
            if (!after.StartsWith(':')) return false;
            return int.TryParse(after[1..], out port);
        }
        int colon = hostPort.LastIndexOf(':');
        if (colon < 0) return false;
        return int.TryParse(hostPort[(colon + 1)..], out port);
    }

    private static ServerNode? ParseVless(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return null;
        if (string.IsNullOrWhiteSpace(uri.Host)) return null;
        int port = TryExtractExplicitPort(raw, out var expPort) ? expPort : (uri.Port > 0 ? uri.Port : 443);
        if (!IsValidPort(port)) return null;
        var q = HttpUtility.ParseQueryString(uri.Query);
        var name = UnescapeFragment(uri.Fragment, $"{uri.Host}:{port}");
        return new ServerNode
        {
            Id = StableId(raw),
            Name = name,
            Protocol = ProxyProtocol.Vless,
            Host = uri.Host,
            Port = port,
            RawUri = raw,
            UuidOrPassword = Uri.UnescapeDataString(uri.UserInfo),
            Encryption = q["encryption"] ?? "none",
            Flow = q["flow"] ?? "",
            Network = (q["type"] ?? "tcp").ToLowerInvariant(),
            Security = (q["security"] ?? "none").ToLowerInvariant(),
            Sni = q["sni"] ?? "",
            Fingerprint = q["fp"] ?? "chrome",
            RealityPublicKey = q["pbk"] ?? "",
            RealityShortId = q["sid"] ?? "",
            RealitySpiderX = q["spx"] ?? "/",
            Alpn = q["alpn"] ?? "",
            WsHost = q["host"] ?? "",
            WsPath = q["path"] ?? "/",
            GrpcServiceName = q["serviceName"] ?? "",
            AllowInsecure = (q["allowInsecure"] ?? "") is "1" or "true",
            PinnedPeerCertSha256 = q["pcs"] ?? "",
            VerifyPeerCertByName = q["vcn"] ?? ""
        };
    }

    private static ServerNode? ParseShadowsocks(string raw)
    {
        // Supports SIP002: ss://base64(method:pass)@host:port?params#remark
        // Supports SS-2022 where pass itself contains ':' (must split on FIRST colon only!)
        // Also supports legacy ss://base64(method:pass@host:port)#remark
        string body = raw["ss://".Length..];
        string remark = "";
        int hashIdx = body.IndexOf('#');
        if (hashIdx >= 0)
        {
            remark = Uri.UnescapeDataString(body[(hashIdx + 1)..]);
            body = body[..hashIdx];
        }

        string queryStr = "";
        int qIdx = body.IndexOf('?');
        if (qIdx >= 0)
        {
            queryStr = body[(qIdx + 1)..];
            body = body[..qIdx];
        }

        string methodAndPass;
        string hostPort;

        int atIdx = body.LastIndexOf('@');
        if (atIdx >= 0)
        {
            var userPart = Uri.UnescapeDataString(body[..atIdx]);
            hostPort = body[(atIdx + 1)..];
            methodAndPass = userPart.Contains(':') ? userPart : (TryDecodeBase64(userPart) ?? userPart);
        }
        else
        {
            var decoded = TryDecodeBase64(body);
            if (string.IsNullOrEmpty(decoded)) return null;
            int at2 = decoded.LastIndexOf('@');
            if (at2 < 0) return null;
            methodAndPass = decoded[..at2];
            hostPort = decoded[(at2 + 1)..];
        }

        int firstColon = methodAndPass.IndexOf(':');
        if (firstColon <= 0) return null;
        string method = methodAndPass[..firstColon];
        string password = methodAndPass[(firstColon + 1)..];

        if (!TrySplitHostPort(hostPort, out var host, out var port) || string.IsNullOrWhiteSpace(host) || !IsValidPort(port))
            return null;
        var q = HttpUtility.ParseQueryString(queryStr);

        return new ServerNode
        {
            Id = StableId(raw),
            Name = string.IsNullOrWhiteSpace(remark) ? $"{host}:{port}" : remark,
            Protocol = ProxyProtocol.Shadowsocks,
            Host = host,
            Port = port,
            RawUri = raw,
            SsMethod = method,
            SsPlugin = q["plugin"] ?? "",
            UuidOrPassword = password,
            Network = (q["type"] ?? "tcp").ToLowerInvariant(),
            Security = (q["security"] ?? "none").ToLowerInvariant(),
            WsHost = q["host"] ?? "",
            WsPath = q["path"] ?? "/"
        };
    }

    private static ServerNode? ParseTrojan(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return null;
        if (string.IsNullOrWhiteSpace(uri.Host)) return null;
        int port = TryExtractExplicitPort(raw, out var expPort) ? expPort : (uri.Port > 0 ? uri.Port : 443);
        if (!IsValidPort(port)) return null;
        var q = HttpUtility.ParseQueryString(uri.Query);
        return new ServerNode
        {
            Id = StableId(raw),
            Name = UnescapeFragment(uri.Fragment, $"{uri.Host}:{port}"),
            Protocol = ProxyProtocol.Trojan,
            Host = uri.Host,
            Port = port,
            RawUri = raw,
            UuidOrPassword = Uri.UnescapeDataString(uri.UserInfo),
            Network = (q["type"] ?? "tcp").ToLowerInvariant(),
            Security = (q["security"] ?? "tls").ToLowerInvariant(),
            Sni = q["sni"] ?? uri.Host,
            Fingerprint = q["fp"] ?? "chrome",
            Alpn = q["alpn"] ?? "",
            WsHost = q["host"] ?? "",
            WsPath = q["path"] ?? "/",
            GrpcServiceName = q["serviceName"] ?? "",
            AllowInsecure = (q["allowInsecure"] ?? "") is "1" or "true",
            PinnedPeerCertSha256 = q["pcs"] ?? "",
            VerifyPeerCertByName = q["vcn"] ?? ""
        };
    }

    private static ServerNode? ParseVmess(string raw)
    {
        var b64 = raw["vmess://".Length..].Trim();
        var json = TryDecodeBase64(b64);
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            string GetStr(string k, string def = "") => r.TryGetProperty(k, out var v) ? (v.ValueKind == JsonValueKind.Number ? v.GetRawText() : v.GetString() ?? def) : def;
            if (!int.TryParse(GetStr("port", ""), out var port) || !IsValidPort(port)) return null;
            int aid = int.TryParse(GetStr("aid", "0"), out var a) ? a : 0;
            var host = GetStr("add");
            if (string.IsNullOrWhiteSpace(host)) return null;
            return new ServerNode
            {
                Id = StableId(raw),
                Name = GetStr("ps", $"{host}:{port}"),
                Protocol = ProxyProtocol.Vmess,
                Host = host,
                Port = port,
                RawUri = raw,
                UuidOrPassword = GetStr("id"),
                AlterId = aid,
                Encryption = GetStr("scy", "auto"),
                Network = GetStr("net", "tcp").ToLowerInvariant(),
                Security = GetStr("tls", "none").ToLowerInvariant() == "tls" ? "tls" : "none",
                Sni = GetStr("sni"),
                WsHost = GetStr("host"),
                WsPath = GetStr("path", "/")
            };
        }
        catch
        {
            return null;
        }
    }

    private static bool TrySplitHostPort(string input, out string host, out int port)
    {
        host = "";
        port = 0;
        input = input.Trim().TrimEnd('/');
        if (input.StartsWith('['))
        {
            int close = input.IndexOf(']');
            if (close < 0) return false;
            host = input[1..close];
            var rest = input[(close + 1)..].TrimStart(':');
            return int.TryParse(rest, out port);
        }
        int colon = input.LastIndexOf(':');
        if (colon <= 0) return false;
        host = input[..colon];
        return int.TryParse(input[(colon + 1)..], out port);
    }

    private static string UnescapeFragment(string frag, string fallback)
    {
        var s = Uri.UnescapeDataString((frag ?? "").TrimStart('#')).Trim();
        return string.IsNullOrWhiteSpace(s) ? fallback : s;
    }

    private static string? TryDecodeBase64(string input)
    {
        try
        {
            var s = input.Trim().Replace('-', '+').Replace('_', '/');
            int mod = s.Length % 4;
            if (mod > 0) s = s.PadRight(s.Length + (4 - mod), '=');
            return Encoding.UTF8.GetString(Convert.FromBase64String(s));
        }
        catch
        {
            return null;
        }
    }

    private static string StableId(string raw)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash)[..12].ToLowerInvariant();
    }
}
