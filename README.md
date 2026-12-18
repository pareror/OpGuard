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

- **Zero-Trust Verified OP Whitelist (UUID-Based):**
  - Console-only whitelist management (`/opguard whitelist add|remove|list|clear`) so even a compromised in-game admin cannot whitelist an attacker.
  - Real-time + periodic `ops.json` and online OP sweeps: instantaneously strips unauthorized OP, switches to Survival, logs `CRITICAL`, runs customizable punishment commands, and alerts Discord.
- **Zero-Privilege Quarantine & Staff MFA (Zero Dependencies):**
  - **Suspends OP during Quarantine (`setOp(false)`):** blocks movement, chat, commands, WorldEdit, F3+N/F3+F4 gamemode switches, portals, ender pearls/teleports, inventory drag/creative, item swaps, book/sign edits, and entity interactions — restoring OP only after cryptographic verification.
  - **PBKDF2WithHmacSHA256** (120,000 iterations + 128-bit random salt, async verification + 1.5s rate limit) Staff PINs.
  - **RFC 6238 TOTP 2FA with Anti-Replay** + **Pure-Java In-Game QR Code Map** (`/opsetup totp` gives a scannable `FILLED_MAP` directly in your hand for Google Authenticator / Authy / 1Password / Bitwarden — no external libraries or web services!).
  - **6 One-Time Backup Recovery Codes** (hashed with PBKDF2) generated on TOTP confirmation or `/opsetup backup`.
  - **Non-OP Staff Protection (`opguard.require-auth`)** & **Cross-Reconnect UUID+IP Lockout** (`lockout-minutes`).
  - **Manual Session Lock (`/oplock`):** lock your own staff session immediately before going AFK or to test `/opauth`.
- **Log4j2 Sensitive Command Redaction:**
  - Automatically attaches a Log4j2 filter so `/opauth`, `/2fa`, `/staffauth`, `/opsetup pin`, and `/opsetup confirm` are **never** logged in plaintext to console or `logs/latest.log`.
- **Plugin JAR File Integrity Monitor (FIM):**
  - Computes SHA-256 checksums of every `.jar` in `plugins/` on startup (`plugins/OpGuard/data/fim_hashes.yml`), alerting Console + Discord on unexpected additions, removals, or modifications (`/opguard fim check|accept`).
- **Temporary OP (`/tempop <player> <duration> [reason]`):**
  - Auto-expiring OP (`30s`, `15m`, `2h`, `1d`) that persists safely across restarts.
- **Wildcard & Privilege Escalation Guard:**
  - Monitors non-whitelisted players (without `opguard.trusted-staff`) for unexpected `*`, `luckperms.*`, or `opguard.admin` permissions.
- **Hardened Command & Tab-Complete Guard:**
  - Case-insensitive, namespace-stripping interceptor with `/execute ... run <cmd>` unwrapping (blocks `/minecraft:op`, `/execute as @a run op`, `/bukkit:pl`, etc., without false positives like blocking `/menu` when `/me` is blocked), Command Block `/op` blocking, and Tab-Complete hiding.
- **Deep Container Illegal Item & Over-Max Enchantment Guard:**
  - Recursively inspects hands, off-hand, hotbar, pickups, **Shulker Boxes, Chests, and Bundles** for Command Blocks, Structure Blocks, Jigsaw, Debug Stick, Barrier, and illegal over-level enchantments.
- **Async Discord Webhook Alerts, Daily Audit Logs & Multi-Language (`en` / `it`).**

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
