using System.Text.Json;
using System.Text.Json.Nodes;

namespace XGate.Core;

public static class XrayConfigBuilder
{
    public const int LocalSocksPort = 20808;

    public static string BuildJson(
        ServerNode node,
        VpnRouteMode routeMode,
        int socksPort = LocalSocksPort,
        string? physicalInterfaceAlias = null,
        string? resolvedServerIp = null,
        bool blockQuic = true)
    {
        var proxyOutbound = BuildProxyOutbound(node, physicalInterfaceAlias, resolvedServerIp);

        var directSockOpt = new JsonObject { ["domainStrategy"] = "UseIPv4" };
        if (!string.IsNullOrWhiteSpace(physicalInterfaceAlias))
        {
            directSockOpt["interface"] = physicalInterfaceAlias;
        }

        var directOutbound = new JsonObject
        {
            ["tag"] = "direct",
            ["protocol"] = "freedom",
            ["streamSettings"] = new JsonObject
            {
                ["sockopt"] = directSockOpt
            }
        };

        var outbounds = new JsonArray
        {
            proxyOutbound,
            directOutbound,
            new JsonObject
            {
                ["tag"] = "dns-out",
                ["protocol"] = "dns"
            },
            new JsonObject
            {
                ["tag"] = "block",
                ["protocol"] = "blackhole"
            }
        };

        var routingRules = new JsonArray
        {
            // Intercept port 53 UDP/TCP DNS queries from tun2socks and resolve cleanly via encrypted DoH inside tunnel
            new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray { "socks-in" },
                ["port"] = 53,
                ["outboundTag"] = "dns-out"
            }
        };

        if (routeMode == VpnRouteMode.BypassIran)
        {
            // Route Iran DNS queries directly over physical uplink (NEVER through foreign VPN server!)
            // so domestic GeoDNS/CDNs (ArvanCloud, IranServer, ParsPack, download mirrors) return real IR edge IPs.
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray { "dns-ir" },
                ["outboundTag"] = "direct"
            });
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["ip"] = new JsonArray { "217.218.155.155/32" },
                ["outboundTag"] = "direct"
            });
        }

        // Guarantee DNS-module DoH / TCP lookups always go through proxy (never hang on filtered ISP)
        routingRules.Add(new JsonObject
        {
            ["type"] = "field",
            ["inboundTag"] = new JsonArray { "dns-remote" },
            ["outboundTag"] = "proxy"
        });
        routingRules.Add(new JsonObject
        {
            ["type"] = "field",
            ["ip"] = new JsonArray { "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32" },
            ["outboundTag"] = "proxy"
        });
        // Optionally block QUIC (UDP:443) so browsers fall back to TCP HTTP/2 inside the tunnel
        // (always blocked in StrictAntiLeak; configurable in Global & Bypass IR for HTTP/3 speed).
        if (blockQuic || routeMode == VpnRouteMode.StrictAntiLeak)
        {
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray { "socks-in" },
                ["network"] = "udp",
                ["port"] = 443,
                ["outboundTag"] = "block"
            });
        }
        routingRules.Add(new JsonObject
        {
            ["type"] = "field",
            ["ip"] = new JsonArray { "geoip:private" },
            ["outboundTag"] = "direct"
        });

        if (routeMode == VpnRouteMode.StrictAntiLeak)
        {
            // Sensitive anti-leak mode: block WebRTC STUN/TURN UDP + DNS-over-TLS bypass inside the tunnel
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray { "socks-in" },
                ["network"] = "udp",
                ["port"] = "3478,3479,5349,19302-19309",
                ["outboundTag"] = "block"
            });
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray { "socks-in" },
                ["network"] = "tcp,udp",
                ["port"] = "853,5353,5355",
                ["outboundTag"] = "block"
            });
        }

        if (routeMode == VpnRouteMode.BypassIran)
        {
            // Route strictly by verified Iranian IP space (Chocolate4U geoip:ir includes MaxMind + IP2Location +
            // ArvanCloud, DerakCloud, IranServer, ParsPack & messengers).
            // Intentionally omit blind geosite:category-ir routing AND omit any catch-all proxy rule:
            //   - Without a catch-all rule, Xray IPIfNonMatch actually resolves non-.ir domains (e.g. downloadha.com,
            //     par30games.net, brand-new IDM hosts) to IP on Pass 2 and routes Iranian IPs directly.
            //   - Censored Cloudflare-hosted domains inside category-ir (e.g. hexdownload.com -> 10.10.34.35) get
            //     rejected by expectIPs on dns-ir, fall back to 1.1.1.1 DoH, and stay safely routed via proxy!
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["ip"] = new JsonArray { "geoip:ir" },
                ["outboundTag"] = "direct"
            });
        }
        else
        {
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["network"] = "tcp,udp",
                ["outboundTag"] = "proxy"
            });
        }

        // Match v2rayN stability: static DNS hosts prevent DoH bootstrap stalls,
        // and tcp://1.1.1.1 replaces plain UDP 8.8.8.8 which drops on filtered Iran ISPs.
        var dnsHosts = new JsonObject
        {
            ["cloudflare-dns.com"] = new JsonArray { "1.1.1.1", "1.0.0.1" },
            ["one.one.one.one"] = new JsonArray { "1.1.1.1", "1.0.0.1" },
            ["dns.google"] = new JsonArray { "8.8.8.8", "8.8.4.4" }
        };

        var dnsServers = new JsonArray();
        if (routeMode == VpnRouteMode.BypassIran)
        {
            // Own tag ("dns-ir") ensures queries go direct over Ethernet/Wi-Fi.
            // expectIPs discards Iran censorship sinkholes (e.g. 10.10.34.35) and falls back to foreign DoH automatically.
            dnsServers.Add(new JsonObject
            {
                ["tag"] = "dns-ir",
                ["address"] = "217.218.155.155",
                ["port"] = 53,
                ["domains"] = new JsonArray { "geosite:category-ir", "domain:ir" },
                ["expectIPs"] = new JsonArray { "geoip:ir" },
                ["skipFallback"] = true
            });
        }
        dnsServers.Add("https://1.1.1.1/dns-query");
        dnsServers.Add("https://8.8.8.8/dns-query");
        if (routeMode != VpnRouteMode.StrictAntiLeak)
        {
            dnsServers.Add("tcp://1.1.1.1");
        }

        // Global/Strict modes use AsIs (matches true tunnel behavior & eliminates blocking DNS lookups per connection);
        // BypassIran uses IPIfNonMatch for geoip:ir accuracy.
        var domainStrategy = routeMode == VpnRouteMode.BypassIran ? "IPIfNonMatch" : "AsIs";

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["policy"] = new JsonObject
            {
                ["levels"] = new JsonObject
                {
                    ["0"] = new JsonObject
                    {
                        ["handshake"] = 8,
                        ["connIdle"] = 300,
                        ["uplinkOnly"] = 2,
                        ["downlinkOnly"] = 5
                    }
                }
            },
            ["dns"] = new JsonObject
            {
                ["tag"] = "dns-remote",
                ["hosts"] = dnsHosts,
                ["servers"] = dnsServers,
                ["queryStrategy"] = "UseIPv4",
                ["disableFallback"] = false
            },
            ["inbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["tag"] = "socks-in",
                    ["listen"] = "127.0.0.1",
                    ["port"] = socksPort,
                    ["protocol"] = "socks",
                    ["settings"] = new JsonObject
                    {
                        ["auth"] = "noauth",
                        ["udp"] = true
                    },
                    ["sniffing"] = new JsonObject
                    {
                        ["enabled"] = true,
                        ["destOverride"] = new JsonArray { "http", "tls", "quic" },
                        ["routeOnly"] = true
                    }
                }
            },
            ["outbounds"] = outbounds,
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = domainStrategy,
                ["rules"] = routingRules
            }
        };

        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    private static JsonObject BuildProxyOutbound(ServerNode node, string? physicalInterfaceAlias, string? resolvedServerIp)
    {
        // When resolvedServerIp is supplied, pin outbound dial address to that exact IPv4 so Xray's own DNS
        // never drifts to a different CDN IP than the /32 bypass route & Kill Switch allowlist!
        // SNI (serverName) and HTTP Host headers still use node.Sni / node.WsHost / node.Host unchanged.
        var dialAddress = !string.IsNullOrWhiteSpace(resolvedServerIp) ? resolvedServerIp : node.Host;
        var ob = new JsonObject { ["tag"] = "proxy" };

        switch (node.Protocol)
        {
            case ProxyProtocol.Vless:
            {
                ob["protocol"] = "vless";
                var settings = new JsonObject
                {
                    ["address"] = dialAddress,
                    ["port"] = node.Port,
                    ["id"] = node.UuidOrPassword,
                    ["encryption"] = string.IsNullOrWhiteSpace(node.Encryption) ? "none" : node.Encryption
                };
                if (!string.IsNullOrWhiteSpace(node.Flow))
                    settings["flow"] = node.Flow;
                ob["settings"] = settings;
                break;
            }
            case ProxyProtocol.Shadowsocks:
            {
                if (!string.IsNullOrWhiteSpace(node.SsPlugin))
                {
                    throw new InvalidOperationException(
                        $"Shadowsocks SIP003 plugin ('{node.SsPlugin}') is not supported by Xray-core's built-in Shadowsocks outbound.");
                }
                ob["protocol"] = "shadowsocks";
                ob["settings"] = new JsonObject
                {
                    ["address"] = dialAddress,
                    ["port"] = node.Port,
                    ["method"] = node.SsMethod,
                    ["password"] = node.UuidOrPassword
                };
                break;
            }
            case ProxyProtocol.Trojan:
            {
                ob["protocol"] = "trojan";
                ob["settings"] = new JsonObject
                {
                    ["address"] = dialAddress,
                    ["port"] = node.Port,
                    ["password"] = node.UuidOrPassword
                };
                break;
            }
            case ProxyProtocol.Vmess:
            {
                ob["protocol"] = "vmess";
                ob["settings"] = new JsonObject
                {
                    ["address"] = dialAddress,
                    ["port"] = node.Port,
                    ["id"] = node.UuidOrPassword,
                    ["alterId"] = node.AlterId,
                    ["security"] = string.IsNullOrWhiteSpace(node.Encryption) ? "auto" : node.Encryption
                };
                break;
            }
        }

        // Mux is disabled by default in Xray (legacy "mux" block is ignored in Xray 26.12+)
        ob["streamSettings"] = BuildStreamSettings(node, physicalInterfaceAlias);
        return ob;
    }

    private static JsonObject BuildStreamSettings(ServerNode node, string? physicalInterfaceAlias)
    {
        var net = string.IsNullOrWhiteSpace(node.Network) ? "tcp" : node.Network;
        var sec = string.IsNullOrWhiteSpace(node.Security) ? "none" : node.Security;

        var ss = new JsonObject
        {
            ["network"] = net,
            ["security"] = sec
        };

        // Keep TCP sessions alive across carrier NAT / Iran firewall idle drops (30-60s)
        var sockopt = new JsonObject
        {
            ["domainStrategy"] = "UseIPv4",
            ["tcpKeepAliveIdle"] = 25,
            ["tcpKeepAliveInterval"] = 10,
            ["tcpNoDelay"] = true,
            ["tcpUserTimeout"] = 30000
        };
        if (!string.IsNullOrWhiteSpace(physicalInterfaceAlias))
        {
            sockopt["interface"] = physicalInterfaceAlias;
        }
        ss["sockopt"] = sockopt;

        if (sec == "reality")
        {
            ss["realitySettings"] = new JsonObject
            {
                ["serverName"] = string.IsNullOrWhiteSpace(node.Sni) ? "www.microsoft.com" : node.Sni,
                ["fingerprint"] = string.IsNullOrWhiteSpace(node.Fingerprint) ? "chrome" : node.Fingerprint,
                ["publicKey"] = node.RealityPublicKey,
                ["shortId"] = node.RealityShortId,
                ["spiderX"] = string.IsNullOrWhiteSpace(node.RealitySpiderX) ? "/" : node.RealitySpiderX
            };
        }
        else if (sec == "tls")
        {
            // NOTE: Xray-core 26.x removed legacy "allowInsecure": true (exit 23).
            // Enforce strict TLS by default, and support Xray 26+ pinnedPeerCertSha256 (pcs) / verifyPeerCertByName (vcn).
            var tls = new JsonObject
            {
                ["serverName"] = string.IsNullOrWhiteSpace(node.Sni) ? node.Host : node.Sni,
                ["fingerprint"] = string.IsNullOrWhiteSpace(node.Fingerprint) ? "chrome" : node.Fingerprint
            };
            if (!string.IsNullOrWhiteSpace(node.PinnedPeerCertSha256))
                tls["pinnedPeerCertSha256"] = node.PinnedPeerCertSha256;
            if (!string.IsNullOrWhiteSpace(node.VerifyPeerCertByName))
                tls["verifyPeerCertByName"] = node.VerifyPeerCertByName;
            if (!string.IsNullOrWhiteSpace(node.Alpn))
            {
                var arr = new JsonArray();
                foreach (var a in node.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    arr.Add(a);
                tls["alpn"] = arr;
            }
            else if (net is "ws" or "httpupgrade")
            {
                // Ensure nginx/CDN WebSocket & HTTPUpgrade upgrades never fail on h2 ALPN
                tls["alpn"] = new JsonArray { "http/1.1" };
            }
            ss["tlsSettings"] = tls;
        }

        // When outbound dial address is pinned to resolvedServerIp (prevents DNS/CDN drift), preserve the
        // node's domain name as the HTTP Host header for ws/httpupgrade/xhttp even when host= was omitted.
        var hostFallback = !System.Net.IPAddress.TryParse(node.Host, out _) ? node.Host : "";
        var effectiveHttpHost = !string.IsNullOrWhiteSpace(node.WsHost) ? node.WsHost : hostFallback;

        if (net == "ws")
        {
            var ws = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(node.WsPath) ? "/" : node.WsPath };
            if (!string.IsNullOrWhiteSpace(effectiveHttpHost))
                ws["headers"] = new JsonObject { ["Host"] = effectiveHttpHost };
            ss["wsSettings"] = ws;
        }
        else if (net == "httpupgrade")
        {
            var hu = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(node.WsPath) ? "/" : node.WsPath };
            if (!string.IsNullOrWhiteSpace(effectiveHttpHost))
                hu["host"] = effectiveHttpHost;
            ss["httpupgradeSettings"] = hu;
        }
        else if (net == "grpc")
        {
            ss["grpcSettings"] = new JsonObject
            {
                ["serviceName"] = node.GrpcServiceName
            };
        }
        else if (net == "xhttp" || net == "splithttp")
        {
            var xh = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(node.WsPath) ? "/" : node.WsPath };
            if (!string.IsNullOrWhiteSpace(effectiveHttpHost)) xh["host"] = effectiveHttpHost;
            ss["xhttpSettings"] = xh;
        }

        return ss;
    }
}
