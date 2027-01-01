namespace XGate.Core;

public enum ProxyProtocol
{
    Vless,
    Shadowsocks,
    Trojan,
    Vmess
}

public enum VpnRouteMode
{
    GlobalTrueVpn,
    BypassIran,
    StrictAntiLeak
}

public enum EngineState
{
    Disconnected,
    Connecting,
    Connected,
    ConnectedUnverified,
    Reconnecting,
    ConnectionLost
}

public sealed class ServerNode
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string Name { get; set; } = "";
    public ProxyProtocol Protocol { get; set; }
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string RawUri { get; set; } = "";

    // VLESS / VMess / Trojan credentials
    public string UuidOrPassword { get; set; } = "";
    public string Encryption { get; set; } = "none";
    public string Flow { get; set; } = "";
    public int AlterId { get; set; }

    // Shadowsocks credentials
    public string SsMethod { get; set; } = "";
    public string SsPlugin { get; set; } = "";

    // Transport & TLS / Reality
    public string Network { get; set; } = "tcp"; // tcp, ws, grpc, xhttp, httpupgrade
    public string Security { get; set; } = "none"; // none, tls, reality
    public string Sni { get; set; } = "";
    public string Fingerprint { get; set; } = "chrome";
    public string RealityPublicKey { get; set; } = "";
    public string RealityShortId { get; set; } = "";
    public string RealitySpiderX { get; set; } = "/";
    public string Alpn { get; set; } = "";
    public string WsHost { get; set; } = "";
    public string WsPath { get; set; } = "/";
    public string GrpcServiceName { get; set; } = "";
    public bool AllowInsecure { get; set; }
    public string PinnedPeerCertSha256 { get; set; } = "";
    public string VerifyPeerCertByName { get; set; } = "";

    // Runtime
    public int? LatencyMs { get; set; }

    public string ProtocolBadge => Protocol switch
    {
        ProxyProtocol.Vless => Security == "reality" ? "VLESS · REALITY" : "VLESS",
        ProxyProtocol.Shadowsocks => SsMethod.StartsWith("2022-", StringComparison.OrdinalIgnoreCase) ? "SS-2022" : "SHADOWSOCKS",
        ProxyProtocol.Trojan => "TROJAN",
        ProxyProtocol.Vmess => "VMESS",
        _ => "PROXY"
    };
}

public sealed class SubscriptionInfo
{
    public string Url { get; set; } = "";
    public long LastSyncedUnix { get; set; }
    public long UploadBytes { get; set; }
    public long DownloadBytes { get; set; }
    public long TotalBytes { get; set; }
    public long ExpireUnix { get; set; }
    public List<ServerNode> Nodes { get; set; } = [];
}

public sealed class AppState
{
    public string SubscriptionUrl { get; set; } = "";
    public SubscriptionInfo? Subscription { get; set; }
    public List<SubscriptionInfo> ExtraSubscriptions { get; set; } = [];
    public List<ServerNode> CustomNodes { get; set; } = [];
    public string? SelectedNodeId { get; set; }
    public VpnRouteMode RouteMode { get; set; } = VpnRouteMode.GlobalTrueVpn;
    public bool KillSwitchEnabled { get; set; } = true;
    public bool BlockQuic { get; set; } = true;
    public bool CompactMode { get; set; } = true;
    public bool TurboFastMode { get; set; }
    public int? CustomTunMtu { get; set; }
    public string? CustomTcpBufferSize { get; set; }
}
