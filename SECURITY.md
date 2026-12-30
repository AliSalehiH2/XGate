# Security & Download Verification Policy

## 1. Official Download Sources (Important)
**Only download XGate from the official GitHub Releases page:**
- Windows: `https://github.com/AliSalehiH2/XGate/releases`
- Android: `https://github.com/AliSalehiH2/XGate-Android/releases`

**Do NOT download XGate from third-party websites, Telegram channels, or unofficial mirrors.**

### Windows Authenticode Notice
XGate is an independent open-source project and does **not** currently purchase a commercial Windows EV/OV Authenticode code-signing certificate. Because of this, Windows SmartScreen may display an "Unknown publisher" warning on first install.

Before running any downloaded installer:
1. Verify you are on the exact official `github.com/AliSalehiH2/XGate/releases` URL over HTTPS.
2. Verify the file's SHA-256 checksum matches the hash published in that release's `version.json` / release notes:
   ```powershell
   Get-FileHash .\XGate-Setup-<version>.exe -Algorithm SHA256
   ```
3. You may also build XGate directly from this open-source repository (`dotnet build XGate.sln -c Release`).

## 2. Cryptographic In-App Update Verification (ECDSA P-256)
Once installed, **in-app updates (delta patches and full installers) are cryptographically verified** by `UpdateChecker.VerifyArtifactSignature` using an **offline-held ECDSA P-256 (`NISTP256`) release signing key** whose public key is pinned inside `XGate.Core`:
- Even if the GitHub repository or release server were compromised, an attacker without the offline private key cannot push an in-app update that existing XGate installations will execute.
- Every update must pass strict OS HTTPS validation, SHA-256 checksum verification, AND pinned ECDSA P-256 signature verification before extraction or launch.
- Upstream core binaries (`xray.exe`, `tun2socks.exe`) are **never** downloaded or replaced automatically in the background; they only update when you explicitly click **Check Updates** (and are SHA-256 verified into Admin-locked `%ProgramData%\XGate\core`).

## 3. Privilege Boundary & Leak Protection
- **Strict TLS everywhere:** Zero `RemoteCertificateValidationCallback` / `trustAll` bypasses anywhere in the codebase (enforced by CI). Plain `http://` subscription URLs and `HTTPS -> HTTP` redirect downgrades are rejected by default, with a 5 MB response cap and 2,000-node cap.
- **Native WFP Kill Switch (`fwpuclnt.dll`) + Fail-Closed Enforcement:** Uses a dedicated high-priority persistent Windows Filtering Platform sublayer (Mullvad/WireGuard pattern) updated inside an atomic kernel transaction. Permits **only** the active `xray.exe` binary (`FWPM_CONDITION_ALE_APP_ID`) to reach **only** the active VPN server's IP and port, plus Wintun (`198.18.0.1`), loopback, LAN, and strictly scoped DHCPv4 broadcast (`UDP local port 68 -> 255.255.255.255:67` only) — blocking all other **outbound** IPv4 and IPv6 traffic (`ALE_AUTH_CONNECT_V4` / `ALE_AUTH_CONNECT_V6`) across all adapters. *(Scope note: XGate's WFP Kill Switch enforces outbound leak prevention; inbound unsolicited connections remain governed by Windows Defender Firewall's default inbound block policy.)* Post-commit verification checks the **exact** expected filter-key set (`12/12` or `13/13`), inspection distinguishes four states (`Protected` / `Inactive` / `Partial` / `Unknown` — never reporting a partial filter set as `Protected` or a query error as `Inactive`), removal failures are surfaced explicitly, and crash recovery to domain-based servers uses a verified temporary `XGate.exe`-only DoH bootstrap (`https://1.1.1.1/dns-query` & `https://8.8.8.8/resolve`) without unlocking traffic.
- **Admin-locked directories:** Runtime configs (`%ProgramData%\XGate\runtime`), core binaries (`%ProgramData%\XGate\core`), geo data (`%ProgramData%\XGate\geo`), and staged updates (`%ProgramData%\XGate\patch_stage`, `updates`) enforce `BUILTIN\Administrators` ownership, disabled inheritance, anti-symlink/reparse checks, and no non-admin write permissions.
- **Verified network restore:** Windows settings restored from `network-backup.json` preserve exact original `RegistryValueKind` (`REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_BINARY`) and are read back to verify; if any restoration fails, the backup file is retained and surfaced to the user.
- **Opt-in Turbo Fast Mode (OFF by default):** Users who prioritize instant connect/switch speed over strict leak locking may explicitly toggle **⚡ Turbo Fast Mode** (disabled in `Strict` mode). Turbo skips WFP Kill Switch, IPv6/firewall rule installation, Windows proxy backup/cleanup, and blocking exit probes, and enables `MTU 1420` + `4MB` buffers + QUIC/HTTP3. Leave Turbo OFF (the default) whenever Kill Switch and anti-leak protections are desired.
- **Encrypted local state:** Subscription URLs and server credentials in `state.json` are encrypted at rest with Windows DPAPI (`CurrentUser`).

## 4. Network & Privacy Transparency
XGate contains zero analytics SDKs or telemetry. Operational network requests made by the client:
- **GitHub Releases (`github.com` / `api.github.com`):** App update checks, optional manual Xray/tun2socks core updates, and 7-day Iran Geo rule refreshes (`Chocolate4U/Iran-v2ray-rules` + `cdn.jsdelivr.net` fallback).
- **Your subscription provider:** Only when you click **Sync** or import a URL.
- **Tunnel health & diagnostics (`api.ipify.org`, `www.gstatic.com/generate_204`, `gemini.google.com`):** Used inside the tunnel on connect / diagnostics to verify exit IP and reachability.
- **DNS behavior:**
  - *Initial server hostname lookup:* If your node uses a domain name (not a numeric IP), Windows DNS resolves it once before the tunnel starts.
  - *Global & Strict modes:* DNS is routed over encrypted DoH (`1.1.1.1` / `8.8.8.8`) through the tunnel.
  - *Bypass Iran mode:* Domestic `.ir` / `geoip:ir` queries intentionally use the domestic resolver (`217.218.155.155`) for local CDN speed — this is a split-routing convenience mode, not full local-ISP privacy.

## 5. Reporting a Vulnerability
Please open a GitHub Security Advisory or issue on `AliSalehiH2/XGate` with reproduction steps.
