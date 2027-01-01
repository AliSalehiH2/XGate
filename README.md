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
- **True Wintun TUN mode:** OS-level routing (MTU 1360, 2 MB per-socket buffers, optional Block QUIC toggle for HTTP/3 speed) independent of WinINet/WinHTTP/proxy env vars — preserves your Windows settings at startup and verifies backup/restore on disconnect or uninstall.
- **Native WFP Kill Switch (`fwpuclnt.dll`) + Fail-Closed Preconditions:** Mullvad/WireGuard-style dedicated persistent Windows Filtering Platform sublayer with atomic kernel transactions (zero switch gap) that allows **only** `xray.exe` → active server IP:port plus Wintun/LAN, blocks all other IPv4/IPv6 across all adapters, is toggleable from the left sidebar, and **aborts fail-closed** if Kill Switch, IPv6 block, or Strict firewall rules fail to arm.
- **Kernel Bypass IR:** Installs non-persistent Win32 `CreateIpForwardEntry2` routes for `geoip:ir` (with CIDR hijack bounds) so domestic traffic exits your NIC directly at MTU 1500.
- **Strict Anti-Leak mode:** Reversible WebRTC STUN, DoT, LLMNR/SMHNR, IPv6, browser DoH, and QUIC hardening with pre-change registry backup and exact restore on disconnect/uninstall.
- **Signed In-App Updates & Protected Core/Geo Storage:** In-app updates verify an **offline-held ECDSA P-256 signature** pinned in `XGate.Core` plus SHA-256 over strict HTTPS. Pure data Iran Geo rules (`geoip.dat`/`geosite.dat`) refresh automatically every 7 days into Admin-locked `%ProgramData%\XGate\geo` (SHA-256 + CIDR-bounded), while `xray.exe` and `tun2socks.exe` only update manually when you click **Check Updates**.
- **Network Doctor:** 15 automated Windows/ISP checks with bilingual (EN/FA) verdict summary, 1-click fixes, and privacy-safe report export (automatically redacts your real IP when disconnected).
- **Protocols:** `VLESS` (Reality/TLS/`ws`/`httpupgrade`/`grpc`/`xhttp`, Xray 26+ `pcs`/`vcn`), `Shadowsocks` (incl. `2022-blake3-*`), `Trojan`, and `VMess` (warns before connecting to plaintext `security=none` links).
- **UI:** Matte obsidian interface with **3 view modes** — a floating topmost **Mini Orb Widget** (`98 × 98` with hover-only restore buttons), a horizontal **Windscribe-clean Compact mode** (`368 × 178`, `206` tall with KS banner, Sync + server dropdown + inline toggles), and the classic **Full Dashboard** (`1120 × 740`) — featuring **Auto-Tune** (Path MTU, RTT/jitter/loss, Safe vs. Unsafe Turbo recommendation) + **Reset Default**, live streaming pings, reworked **Diagnostics & Auto-Fix** view, horizontal Iran tricolour bezel, horizontal Lion & Sun flag pip, and GPU-cached Persian Shamsa astrolabe halo/connecting animations.

## Security & Verification
- **Strict TLS everywhere:** Every HTTP client (`CoreHttp`) enforces standard Windows OS certificate validation across app updates, core updates, geo rules, subscriptions, latency benchmarks, tunnel probes, and diagnostics — zero `RemoteCertificateValidationCallback` bypasses anywhere (enforced by CI). Plain `http://` subscription URLs are blocked by default.
- **Cryptographic in-app updates:** In-app patches and installers must pass pinned offline **ECDSA P-256** signature verification + SHA-256 verification before extraction or execution.
- **Privilege-boundary protection:** Runtime configs, core binaries, geo rules, and staged updates use Admin-owned, ACL-locked `%ProgramData%\XGate\` directories (`Administrators` & `SYSTEM` write-only; `runtime\` no-user-read) with anti-symlink checks.
- **Encrypted local state:** `state.json` (subscription URLs, UUIDs, Shadowsocks keys) is encrypted at rest with Windows DPAPI (`CurrentUser`), and damaged files are backed up rather than silently overwritten.
- **Official downloads & Authenticode notice:** Only download releases from `https://github.com/AliSalehiH2/XGate/releases` — never from unofficial mirrors. Windows installers do not currently carry a paid commercial Authenticode certificate (SmartScreen may prompt on first install); verify the published SHA-256 checksum or build from source. See [SECURITY.md](SECURITY.md) for full details.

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
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_release.ps1 -Version "1.7.0.1"
```

## Contributors
- **[@AliSalehiH2](https://github.com/AliSalehiH2)** — Creator & Maintainer
- **AliReza Tajic** — UI ideas & feedback (especially the Orb & floating Mini widget design)

## License
MIT License — see [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for bundled third-party components.
