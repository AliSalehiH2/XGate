using System.Net;
using System.Net.Http.Headers;

namespace XGate.Core;

/// <summary>
/// Centralized HTTP client factory enforcing strict OS TLS certificate validation
/// and direct socket connections (immune to stale Windows proxy settings / env vars).
/// </summary>
public static class CoreHttp
{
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
}
