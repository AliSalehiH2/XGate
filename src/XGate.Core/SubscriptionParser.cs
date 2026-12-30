using System.Collections.Specialized;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;

namespace XGate.Core;

public static class SubscriptionParser
{
    public static async Task<SubscriptionInfo> FetchAndParseAsync(string url, CancellationToken ct = default)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException("Enter a valid http:// or https:// subscription link.");
        }

        // Force 100% direct clean socket — NEVER obey Windows Internet Settings, PAC, or HTTP_PROXY env vars!
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            Proxy = null,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromSeconds(30),
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            }
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(18) };
        http.DefaultRequestHeaders.UserAgent.Clear();
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("XGate", "1.1"));

        using var resp = await http.GetAsync(uri, ct);
        resp.EnsureSuccessStatusCode();
        var body = (await resp.Content.ReadAsStringAsync(ct)).Trim();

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

    private static ServerNode? ParseVless(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return null;
        var q = HttpUtility.ParseQueryString(uri.Query);
        var name = UnescapeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}");
        return new ServerNode
        {
            Id = StableId(raw),
            Name = name,
            Protocol = ProxyProtocol.Vless,
            Host = uri.Host,
            Port = uri.Port > 0 ? uri.Port : 443,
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
            AllowInsecure = (q["allowInsecure"] ?? "") is "1" or "true"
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

        if (!TrySplitHostPort(hostPort, out var host, out var port)) return null;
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
        var q = HttpUtility.ParseQueryString(uri.Query);
        return new ServerNode
        {
            Id = StableId(raw),
            Name = UnescapeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Protocol = ProxyProtocol.Trojan,
            Host = uri.Host,
            Port = uri.Port > 0 ? uri.Port : 443,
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
            AllowInsecure = (q["allowInsecure"] ?? "") is "1" or "true"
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
            int port = int.TryParse(GetStr("port", "443"), out var p) ? p : 443;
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
