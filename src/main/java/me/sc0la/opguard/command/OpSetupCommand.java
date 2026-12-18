package me.sc0la.opguard.command;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.auth.CryptoUtil;
import me.sc0la.opguard.auth.QrCodeGenerator;
import me.sc0la.opguard.storage.AuditLogger;
import me.sc0la.opguard.storage.OperatorStore;
import org.bukkit.Bukkit;
import org.bukkit.Sound;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.entity.Player;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;

public final class OpSetupCommand implements TabExecutor {
    private final OpGuardPlugin plugin;

    public OpSetupCommand(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (!(sender instanceof Player p)) {
            sender.sendMessage("Players only.");
            return true;
        }
        if (!plugin.getAuth().isProtectedStaff(p)) {
            plugin.getCfg().send(p, "no-permission");
            return true;
        }

        OperatorStore.OperatorRecord rec = plugin.getStore().getOrCreate(p.getUniqueId(), p.getName());
        String mode = plugin.getAuth().getAuthMode();

        // Must authenticate FIRST if already configured and currently quarantined!
        if (rec.hasConfiguredForMode(mode) && plugin.getAuth().isQuarantined(p.getUniqueId())) {
            plugin.getCfg().send(p, "auth.quarantined-action");
            return true;
        }

        if (args.length < 1) {
            plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup <pin <4-16 chars> | totp | confirm <6-digit-code> | backup>");
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "pin" -> {
                if (mode.equals("TOTP")) {
                    plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
                    return true;
                }
                if (args.length < 2 || args[1].length() < 4 || args[1].length() > 16) {
                    plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup pin <4-16 characters>");
                    return true;
                }
                final String rawPin = args[1];
                CompletableFuture.supplyAsync(() -> {
                    String salt = CryptoUtil.generateSalt();
                    String hash = CryptoUtil.hashPin(rawPin, salt);
                    return new String[]{salt, hash};
                }).thenAccept(pair -> Bukkit.getScheduler().runTask(plugin, () -> {
                    if (!p.isOnline()) return;
                    rec.pinSalt = pair[0];
                    rec.pinHash = pair[1];
                    plugin.getAuth().unlockSession(p, rec);
                    plugin.getCfg().send(p, "auth.setup-pin-success");
                    p.resetTitle();
                    p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.3f);
                    plugin.getAudit().log(AuditLogger.Severity.INFO, "AUTH_SETUP",
                            "Staff/OP " + p.getName() + " configured PBKDF2 Staff PIN.");
                }));
            }
            case "totp" -> {
                if (mode.equals("PIN")) {
                    plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
                    return true;
                }
                String secret = CryptoUtil.generateTotpSecret();
                rec.pendingTotpSecret = secret;
                plugin.getCfg().send(p, "auth.setup-totp-secret", "%secret%", secret);
                plugin.getCfg().send(p, "auth.setup-totp-confirm");

                if (plugin.getConfig().getBoolean("auth.qr-map-enabled", true)) {
                    String issuer = plugin.getConfig().getString("auth.totp-issuer", "OpGuard");
                    String uri = CryptoUtil.buildOtpAuthUri(issuer, p.getName(), secret);
                    QrCodeGenerator.giveQrMap(plugin, p, uri);
                }
            }
            case "confirm" -> {
                if (args.length < 2 || rec.pendingTotpSecret == null || rec.pendingTotpSecret.isEmpty()) {
                    plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup totp -> /opsetup confirm <6-digit-code>");
                    return true;
                }
                long matchedStep = CryptoUtil.verifyTotpAntiReplay(rec.pendingTotpSecret, args[1], -1L);
                if (matchedStep > 0) {
                    rec.totpSecret = rec.pendingTotpSecret;
                    rec.pendingTotpSecret = "";
                    rec.totpEnabled = true;
                    rec.lastTotpStep = matchedStep;
                    plugin.getAuth().unlockSession(p, rec);
                    plugin.getCfg().send(p, "auth.setup-totp-success");
                    p.resetTitle();
                    p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.3f);
                    plugin.getAudit().log(AuditLogger.Severity.INFO, "AUTH_SETUP",
                            "Staff/OP " + p.getName() + " enabled RFC 6238 TOTP 2FA.");
                    generateAndSendBackupCodes(p, rec);
                } else {
                    plugin.getCfg().send(p, "auth.failed", "%remaining%", "∞");
                }
            }
            case "backup" -> {
                if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
                    plugin.getCfg().send(p, "auth.quarantined-action");
                    return true;
                }
                generateAndSendBackupCodes(p, rec);
            }
            default -> plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup <pin <newPin>|totp|confirm <code>|backup>");
        }
        return true;
    }

    private void generateAndSendBackupCodes(Player p, OperatorStore.OperatorRecord rec) {
        List<String> plainCodes = CryptoUtil.generateBackupCodes(6);
        CompletableFuture.supplyAsync(() -> {
            List<String> hashed = new ArrayList<>(plainCodes.size());
            for (String c : plainCodes) hashed.add(CryptoUtil.hashBackupCode(c));
            return hashed;
        }).thenAccept(hashed -> Bukkit.getScheduler().runTask(plugin, () -> {
            rec.backupCodeHashes = hashed;
            plugin.getStore().saveAsync();
            if (!p.isOnline()) return;
            plugin.getCfg().send(p, "auth.backup-header");
            p.sendMessage(" §e" + String.join("  §8|  §e", plainCodes));
            plugin.getAudit().log(AuditLogger.Severity.INFO, "BACKUP_CODES_GEN",
                    "Generated 6 one-time backup recovery codes for " + p.getName());
        }));
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        if (args.length == 1) return List.of("pin", "totp", "confirm", "backup");
        return List.of();
    }
}
