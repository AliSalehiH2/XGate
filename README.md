# XGate (Windows)

[![CI](https://github.com/AliSalehiH2/XGate/actions/workflows/ci.yml/badge.svg)](https://github.com/AliSalehiH2/XGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AliSalehiH2/XGate?color=10A86E)](https://github.com/AliSalehiH2/XGate/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

True OS-level Windows VPN client built on **Xray-core**, **tun2socks**, and **Wintun** — inspired by the clean separation of `v2rayN` and `v2rayNG`.

> Android companion app: **[XGate-Android](https://github.com/AliSalehiH2/XGate-Android)**  
> **Global Open-Source Edition:** Contains no built-in servers or personal endpoints. Bring your own `https://` subscription link or node URI, and updates come directly from GitHub Releases over OS-verified HTTPS.

## Screenshots

![XGate Windows Dashboard](docs/screenshots/windows-home.png)

![XGate Windows Connecting Animation](docs/screenshots/windows-connecting.png)

*Screenshots use placeholder addresses (`0.0.0.0` / `example.com`).*

## Features
- **True Wintun TUN mode:** OS-level routing independent of WinINet/WinHTTP/proxy env vars — preserves your Windows settings at startup and backs up / restores original settings on disconnect or uninstall.
- **Firewall Kill Switch + IPv6 Leak Block:** Blocks outbound global IPv6 (`2000::/3`) in all modes so IPv6 never leaks outside the IPv4 Wintun tunnel, and arms a physical-uplink firewall kill switch in Global & Strict modes that stays locked if the tunnel drops unexpectedly until recovery or manual disconnect.
- **Kernel Bypass IR:** Installs non-persistent Win32 `CreateIpForwardEntry2` routes for `geoip:ir` so domestic traffic (including multi-stream downloads) exits your NIC directly at MTU 1500.
- **Strict Anti-Leak mode:** Reversible WebRTC STUN, DoT, LLMNR/SMHNR, IPv6, browser DoH, and QUIC hardening with pre-change registry backup and exact restore on disconnect/uninstall.
- **Admin-Locked Core Updates:** Background SHA-256 verified refresh for `XTLS/Xray-core`, `tun2socks`, and `Chocolate4U/Iran-v2ray-rules` stored strictly in an ACL-locked `%ProgramData%\XGate\core` directory (`SYSTEM` + `Administrators` write-only), verified by extracted binary SHA-256 before execution.
- **Network Doctor:** 15 automated Windows/ISP checks with bilingual (EN/FA) verdict summary, 1-click fixes, and privacy-safe report export (automatically redacts your real IP when disconnected).
- **Protocols:** `VLESS` (Reality/TLS/`ws`/`httpupgrade`/`grpc`/`xhttp`, Xray 26+ `pcs`/`vcn`), `Shadowsocks` (incl. `2022-blake3-*`), `Trojan`, and `VMess`.
- **UI:** Matte obsidian interface with a horizontal Iran tricolour bezel, horizontal Lion & Sun flag pip, and GPU-cached counter-rotating Persian Shamsa astrolabe connecting animation (fully off-UI-thread transitions).

## Security & Verification
- **Strict TLS everywhere:** Every HTTP client (`CoreHttp`) enforces standard Windows OS certificate validation across app updates, core updates, geo rules, subscriptions, latency benchmarks, tunnel probes, and diagnostics — zero `RemoteCertificateValidationCallback` bypasses anywhere (enforced by automated tests in CI). Plain `http://` subscription URLs are blocked by default.
- **Privilege-boundary protection:** Updated core binaries and patch staging use ACL-locked `%ProgramData%\XGate\` directories (`Administrators` & `SYSTEM` write-only; non-elevated users read-only) plus SHA-256 pinning prior to launch.
- **Encrypted local state:** `state.json` (subscription URLs, UUIDs, Shadowsocks keys) is encrypted at rest with Windows DPAPI (`CurrentUser` scope).
- **Zero bundled servers or telemetry:** No hardcoded server IPs, credentials, analytics SDKs, or personal domains.
- **Release binaries note:** Community release installers are **currently unsigned** (Windows SmartScreen may prompt). Every GitHub Release publishes exact SHA-256 checksums, and you can build from source or verify locally (`Get-FileHash`) and scan on [VirusTotal](https://www.virustotal.com/).

## Build & Test
Requirements: **.NET 10 SDK** (Windows x64) and optionally **Inno Setup 6**.

```powershell
# Run offline security & compatibility test suite (no live subscription required)
dotnet build XGate.sln -c Release
dotnet run --project tests/XGate.Tests/XGate.Tests.csproj -c Release
```

To build a release installer + delta patch, place runtime assets inside `assets/`:
- `xray.exe` ([XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases))
- `tun2socks.exe` ([xjasonlyu/tun2socks](https://github.com/xjasonlyu/tun2socks/releases))
- `wintun.dll` ([Wintun](https://www.wintun.net/))
- `geoip.dat` & `geosite.dat` ([Chocolate4U/Iran-v2ray-rules](https://github.com/Chocolate4U/Iran-v2ray-rules/releases))

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_release.ps1 -Version "1.6.0"
```

## Contributors
- **[@AliSalehiH2](https://github.com/AliSalehiH2)** — Creator & Maintainer

## License
MIT License — see [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for bundled third-party components.
