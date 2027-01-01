using System.Net;
using System.Net.Http.Headers;

namespace XGate.Core;

/// <summary>
/// Centralized HTTP client factory enforcing strict OS TLS certificate validation
/// and direct socket connections (immune to stale Windows proxy settings / env vars).
/// </summary>
public static class CoreHttp
{
    public const int DefaultMaxRedirects = 5;

    public static HttpClient CreateDirectClient(
        TimeSpan timeout,
        string userAgentProduct = "XGate-Windows",
        string? userAgentVersion = null,
        bool allowAutoRedirect = true,
        TimeSpan? connectTimeout = null,
        IWebProxy? proxy = null)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = proxy != null,
            Proxy = proxy,
            ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromSeconds(30),
            AllowAutoRedirect = allowAutoRedirect
            // NOTE: Intentionally uses strict OS TLS certificate validation — never bypasses SslPolicyErrors.
        };
        var http = new HttpClient(handler) { Timeout = timeout };
        http.DefaultRequestHeaders.UserAgent.Clear();
        http.DefaultRequestHeaders.UserAgent.Add(
            new ProductInfoHeaderValue(userAgentProduct, userAgentVersion ?? UpdateChecker.CurrentVersion));
        return http;
    }

    public static void ValidateRedirectTarget(Uri currentUri, Uri nextUri, bool allowInsecureHttp = false)
    {
        if (nextUri.Scheme != Uri.UriSchemeHttp && nextUri.Scheme != Uri.UriSchemeHttps)
            throw new InvalidOperationException($"Blocked redirect to unsupported URI scheme '{nextUri.Scheme}'.");

        if (!allowInsecureHttp && nextUri.Scheme == Uri.UriSchemeHttp)
            throw new InvalidOperationException(
                $"Blocked insecure HTTPS -> HTTP redirect downgrade from '{currentUri.Host}' to '{nextUri.Host}'.");
    }

    public static async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(
        HttpClient http,
        Uri initialUri,
        Func<Uri, HttpRequestMessage>? requestFactory = null,
        HttpCompletionOption completionOption = HttpCompletionOption.ResponseHeadersRead,
        bool allowInsecureHttp = false,
        int maxRedirects = DefaultMaxRedirects,
        CancellationToken ct = default)
    {
        if (initialUri.Scheme != Uri.UriSchemeHttp && initialUri.Scheme != Uri.UriSchemeHttps)
            throw new InvalidOperationException($"Unsupported URI scheme '{initialUri.Scheme}'.");
        if (!allowInsecureHttp && initialUri.Scheme == Uri.UriSchemeHttp)
            throw new InvalidOperationException($"Plain http:// URLs are blocked ('{initialUri.Host}'). Use https://.");

        Uri currentUri = initialUri;
        HttpResponseMessage? resp = null;
        try
        {
            for (int hop = 0; hop <= maxRedirects; hop++)
            {
                resp?.Dispose();
                using var req = requestFactory != null ? requestFactory(currentUri) : new HttpRequestMessage(HttpMethod.Get, currentUri);
                resp = await http.SendAsync(req, completionOption, ct);
                int status = (int)resp.StatusCode;
                if (status is 301 or 302 or 303 or 307 or 308 && resp.Headers.Location != null)
                {
                    if (hop == maxRedirects)
                        throw new InvalidOperationException($"Request exceeded maximum redirect limit ({maxRedirects}).");
                    var nextUri = resp.Headers.Location.IsAbsoluteUri
                        ? resp.Headers.Location
                        : new Uri(currentUri, resp.Headers.Location);
                    ValidateRedirectTarget(currentUri, nextUri, allowInsecureHttp);
                    currentUri = nextUri;
                    continue;
                }
                return resp;
            }
            throw new InvalidOperationException($"Request exceeded maximum redirect limit ({maxRedirects}).");
        }
        catch
        {
            resp?.Dispose();
            throw;
        }
    }

    public static async Task<string> ReadBoundedStringAsync(HttpContent content, long maxBytes, CancellationToken ct = default)
    {
        if (content.Headers.ContentLength is { } cl && cl > maxBytes)
            throw new InvalidDataException($"HTTP payload exceeds maximum allowed size ({maxBytes} bytes).");

        await using var stream = await content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buf = new byte[16384];
        long total = 0;
        int read;
        while ((read = await stream.ReadAsync(buf, ct)) > 0)
        {
            total += read;
            if (total > maxBytes)
                throw new InvalidDataException($"HTTP payload exceeded maximum allowed size ({maxBytes} bytes).");
            await ms.WriteAsync(buf.AsMemory(0, read), ct);
        }
        return System.Text.Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    public static async Task<long> CopyToFileBoundedAsync(
        HttpContent content,
        string destPath,
        long maxBytes,
        long fallbackTotalBytes = 0,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        if (content.Headers.ContentLength is { } cl && cl > maxBytes)
            throw new InvalidDataException($"Download exceeds maximum allowed size ({maxBytes} bytes).");

        var total = content.Headers.ContentLength ?? fallbackTotalBytes;
        long readTotal = 0;
        await using var src = await content.ReadAsStreamAsync(ct);
        await using var dst = File.Create(destPath);
        var buffer = new byte[81920];
        int read;
        while ((read = await src.ReadAsync(buffer, ct)) > 0)
        {
            readTotal += read;
            if (readTotal > maxBytes)
                throw new InvalidDataException($"Download exceeded maximum allowed size ({maxBytes} bytes).");
            await dst.WriteAsync(buffer.AsMemory(0, read), ct);
            if (total > 0) progress?.Report(Math.Clamp((double)readTotal / total, 0.0, 1.0));
        }
        return readTotal;
    }
}
