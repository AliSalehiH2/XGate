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
- **Strict TLS everywhere:** Zero `RemoteCertificateValidationCallback` / `trustAll` bypasses anywhere in the codebase (enforced by CI). Plain `http://` subscription URLs are rejected by default.
- **Admin-locked directories:** Runtime configs (`%ProgramData%\XGate\runtime`), core binaries (`%ProgramData%\XGate\core`), geo data (`%ProgramData%\XGate\geo`), and staged updates (`%ProgramData%\XGate\patch_stage`, `updates`) enforce `BUILTIN\Administrators` ownership, disabled inheritance, anti-symlink/reparse checks, and no non-admin write permissions.
- **All-adapter atomic Kill Switch:** Scoped by WFP-valid unicast IPv4 `-LocalAddress` ranges (excluding Wintun `198.18.0.1` and loopback `127.0.0.0/8`) and updated in-place via `Set-NetFirewallRule` (no delete-then-recreate gap). Leftover Kill Switch locks from a previous crash remain armed until you reconnect or explicitly click **Release Kill Switch**.
- **Encrypted local state:** Subscription URLs and server credentials in `state.json` are encrypted at rest with Windows DPAPI (`CurrentUser`).

## 4. Reporting a Vulnerability
Please open a GitHub Security Advisory or issue on `AliSalehiH2/XGate` with reproduction steps.
