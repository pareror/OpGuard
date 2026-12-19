<p align="center">
  <img src=".github/assets/header-banner.png" alt="OpGuard — Zero-Trust OP & Staff Security Suite" width="840"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-2.1.1-10b981?style=for-the-badge" alt="Version"/>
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

<p align="center">
  <img src=".github/assets/features-grid.png" alt="OpGuard Key Features" width="820"/>
</p>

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

1. Drop `OpGuard-2.1.1.jar` into `plugins/`.
2. Start the server (Java 21+ / Java 25 for 26.3). `config.yml` and locale files auto-update seamlessly on upgrades without overwriting your settings!
3. From the **server console**, whitelist your trusted operator(s):
   ```text
   opguard whitelist add <YourUsername>
   op <YourUsername>
   ```
4. Join the server and follow the **Guided Setup Wizard** for Staff PIN or In-Game QR 2FA (mutually exclusive):
   ```text
   /opsetup pin <4-16 chars>
   /opsetup totp
   ```
5. Optionally connect **Discord Webhooks** in 30 seconds (no Bot required!) via `discord-webhook` in `config.yml` and verify with `/opguard discord test`.

---

## Commands & Permissions

| Command | Permission | Notes |
| :--- | :--- | :--- |
| `/opguard status\|check\|audit\|blockcmd\|reload` | `opguard.admin` | General management & audit log |
| `/opguard fim <review\|check\|accept\|reject>` | `opguard.admin` | Interactive clickable SHA-256 FIM review, accept or quarantine |
| `/opguard discord test` | `opguard.admin` | Send a live test embed to Discord webhook |
| `/opguard whitelist <add\|remove\|list\|clear>` | Console-only (default) | Prevents in-game tampering |
| `/opguard clearops` / `/opguard resetauth <player>` | Console-only | Emergency recovery |
| `/op <player>` | `opguard.op` | Requires player in verified whitelist |
| `/deop <player>` | `opguard.deop` | Revokes OP & active TempOP |
| `/tempop <player> <duration> [reason]` | `opguard.tempop` | Auto-expiring temporary OP |
| `/opsetup <pin\|totp\|confirm\|confirm-pin\|backup>` | Verified OP or `opguard.require-auth` | Configure Staff PIN or QR 2FA (mutually exclusive) & Backup Codes |
| `/opauth <pin\|2fa\|backup-code>` | Verified OP or `opguard.require-auth` | Unlock quarantined session (`/2fa`, `/staffauth`) |
| `/oplock` | Verified OP or `opguard.require-auth` | Immediately lock session (Zero-Privilege Quarantine) |

> All bypass and staff permissions (`opguard.bypass.commands`, `opguard.bypass.items`, `opguard.bypass.chat`, `opguard.require-auth`, `opguard.trusted-staff`) default to **`false`** — OPs never inherit them implicitly.

---

## Project Structure

- `src/main/java/me/sc0la/opguard/` — Modern Zero-NMS Java 21+ source (Spigot / Paper 1.20.5 – 26.3)
- `src/main/resources/` — `plugin.yml` (`api-version: 1.20`), `config.yml`, `messages.yml`, `messages_it.yml`
- `pom.xml` — Maven build definition (Spigot/Paper API 1.20.6+, Zero External Dependencies)
