<p align="center">
  <img src=".github/assets/header-banner.png" alt="OpGuard — Zero-Trust OP & Staff Security Suite" width="840"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-2.1.0-10b981?style=for-the-badge" alt="Version"/>
  <img src="https://img.shields.io/badge/Author-sc0la-06b6d4?style=for-the-badge" alt="Author"/>
  <img src="https://img.shields.io/badge/Platform-Spigot%20%7C%20Paper%201.20.5--26.3-0f172a?style=for-the-badge" alt="Platform"/>
  <img src="https://img.shields.io/badge/Java-21%2B-f59e0b?style=for-the-badge" alt="Java 21+"/>
  <img src="https://img.shields.io/badge/Dependencies-ZERO-10b981?style=for-the-badge" alt="Zero Dependencies"/>
</p>

<p align="center">
  <b>Protect your Minecraft server against Force-OP backdoors, <code>ops.json</code> tampering, Staff Account Takeover (ATO), command bypasses, malicious JAR drops, and illegal operator items — with Zero NMS, Zero External Dependencies, and full Spigot + Paper compatibility.</b>
</p>

---

## Key Features

- 🛡️ **Anti-Force-OP & UUID Whitelist** — Console-only OP whitelist with instant `ops.json` & online OP auto-revocation.
- 🔒 **Zero-Privilege Quarantine** — Suspends OP (`setOp(false)`) and blocks movement, commands, WorldEdit & F3+N until `/opauth`.
- 📱 **In-Game QR Code 2FA + Backup Codes** — `/opsetup totp` gives a scannable QR Map (Google Auth / Authy) with Anti-Replay & 6 recovery codes.
- 🔑 **Staff PINs, `/oplock` & Lockout** — Async PBKDF2-SHA256 (120k), non-OP Staff MFA (`opguard.require-auth`) & cross-reconnect brute-force lockout.
- 🕵️ **Log4j2 Secret Redaction** — Automatically hides `/opauth` & `/opsetup` PINs/codes from console and `logs/latest.log`.
- 🧬 **SHA-256 Plugin Integrity Monitor (FIM)** — Detects added, removed, or tampered `.jar` files in `plugins/` on startup.
- ⚡ **TempOP, Command & Item Guard** — Auto-expiring `/tempop`, `/execute ... run` anti-bypass, Tab-Complete hiding & deep Shulker/Bundle item scan.
- 🔔 **Discord Alerts, Audit Logs & i18n** — Real-time Discord webhooks, daily audit logs, Wildcard Guard & built-in English + Italian.

---

## Live Demos

### Zero-Privilege Quarantine & `/opauth`
<p align="center">
  <img src=".github/assets/demo-quarantine-auth.gif" alt="Zero-Privilege Quarantine Demo" width="800"/>
</p>

### In-Game QR Code Map 2FA & Backup Recovery Codes
<p align="center">
  <img src=".github/assets/demo-qr-2fa.gif" alt="In-Game QR 2FA Demo" width="800"/>
</p>

### Anti-Force-OP, SHA-256 Plugin FIM & Discord Alerts
<p align="center">
  <img src=".github/assets/demo-forceop-fim.gif" alt="Anti-Force-OP and FIM Demo" width="800"/>
</p>

---

## Quick Start (Spigot / Paper 1.20.5 – 26.3)

1. Drop `OpGuard-2.1.0.jar` into `plugins/`.
2. Start the server (Java 21+ / Java 25 for 26.3).
3. From the **server console**, whitelist your trusted operator(s):
   ```text
   opguard whitelist add <YourUsername>
   op <YourUsername>
   ```
4. Join the server and set up your Staff PIN or In-Game QR 2FA:
   ```text
   /opsetup pin <4-16 chars>
   /opsetup totp
   /opsetup confirm <6-digit-code>
   ```
5. Test quarantine immediately anytime with `/oplock` (or set `auth.ip-session-hours: 0` in `config.yml` to require `/opauth` on every join).

---

## Commands & Permissions

| Command | Permission | Notes |
| :--- | :--- | :--- |
| `/opguard status\|check\|audit\|blockcmd\|fim\|reload` | `opguard.admin` | General management & FIM |
| `/opguard whitelist <add\|remove\|list\|clear>` | Console-only (default) | Prevents in-game tampering |
| `/opguard clearops` / `/opguard resetauth <player>` | Console-only | Emergency recovery |
| `/op <player>` | `opguard.op` | Requires player in verified whitelist |
| `/deop <player>` | `opguard.deop` | Revokes OP & active TempOP |
| `/tempop <player> <duration> [reason]` | `opguard.tempop` | Auto-expiring temporary OP |
| `/opsetup <pin\|totp\|confirm\|backup>` | Verified OP or `opguard.require-auth` | Configure Staff PIN, QR 2FA & Backup Codes |
| `/opauth <pin\|2fa\|backup-code>` | Verified OP or `opguard.require-auth` | Unlock quarantined session (`/2fa`, `/staffauth`) |
| `/oplock` | Verified OP or `opguard.require-auth` | Immediately lock session (Zero-Privilege Quarantine) |

> All bypass and staff permissions (`opguard.bypass.commands`, `opguard.bypass.items`, `opguard.bypass.chat`, `opguard.require-auth`, `opguard.trusted-staff`) default to **`false`** — OPs never inherit them implicitly.

---

## Project Structure

- `src/main/java/me/sc0la/opguard/` — Modern Zero-NMS Java 21+ source (Spigot / Paper 1.20.5 – 26.3)
- `src/main/resources/` — `plugin.yml` (`api-version: 1.20`), `config.yml`, `messages.yml`, `messages_it.yml`
- `pom.xml` — Maven build definition (Spigot/Paper API 1.20.6+, Zero External Dependencies)
