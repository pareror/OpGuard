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
            plugin.getCfg().send(p, "invalid-usage", "%usage%",
                    "/opsetup <pin <4-16 chars> | totp | confirm <6-digit-code> [confirm] | confirm-pin <6-digit-code> | backup>");
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "pin" -> handleSetupPin(p, rec, mode, args);
            case "confirm-pin" -> handleConfirmPinSwitch(p, rec, mode, args);
            case "totp" -> handleSetupTotp(p, rec, mode);
            case "confirm" -> handleConfirmTotp(p, rec, mode, args);
            case "backup" -> {
                if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
                    plugin.getCfg().send(p, "auth.quarantined-action");
                    return true;
                }
                generateAndSendBackupCodes(p, rec);
            }
            default -> plugin.getCfg().send(p, "invalid-usage", "%usage%",
                    "/opsetup <pin <newPin>|totp|confirm <code> [confirm]|confirm-pin <code>|backup>");
        }
        return true;
    }

    private void handleSetupPin(Player p, OperatorStore.OperatorRecord rec, String mode, String[] args) {
        if (mode.equals("TOTP")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }
        if (args.length < 2 || args[1].length() < 4 || args[1].length() > 16) {
            plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup pin <4-16 characters>");
            return;
        }
        final String rawPin = args[1];

        // Mutually exclusive: if TOTP 2FA is currently active, require explicit Authenticator verification before disabling TOTP!
        if (rec.hasTotp()) {
            rec.pendingPinRaw = rawPin;
            rec.pendingPinExpiresAt = System.currentTimeMillis() + 60_000L;
            plugin.getCfg().send(p, "auth.setup-pin-replace-totp-warning");
            p.playSound(p.getLocation(), Sound.BLOCK_NOTE_BLOCK_PLING, 1f, 0.8f);
            return;
        }

        applyPinAsync(p, rec, rawPin, false, -1L);
    }

    private void handleConfirmPinSwitch(Player p, OperatorStore.OperatorRecord rec, String mode, String[] args) {
        if (mode.equals("TOTP")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }
        if (!rec.hasTotp() || rec.pendingPinRaw == null || rec.pendingPinRaw.isEmpty()
                || System.currentTimeMillis() > rec.pendingPinExpiresAt) {
            rec.pendingPinRaw = "";
            plugin.getCfg().send(p, "auth.setup-pin-no-pending");
            return;
        }
        if (args.length < 2) {
            plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup confirm-pin <current-6-digit-2fa-code>");
            return;
        }
        long matchedStep = CryptoUtil.verifyTotpAntiReplay(rec.totpSecret, args[1], rec.lastTotpStep);
        if (matchedStep <= 0) {
            plugin.getCfg().send(p, "auth.setup-totp-invalid-code");
            p.playSound(p.getLocation(), Sound.ENTITY_VILLAGER_NO, 1f, 1f);
            return;
        }
        final String rawPin = rec.pendingPinRaw;
        rec.pendingPinRaw = "";
        rec.pendingPinExpiresAt = 0L;
        applyPinAsync(p, rec, rawPin, true, matchedStep);
    }

    private void applyPinAsync(Player p, OperatorStore.OperatorRecord rec, String rawPin, boolean disabledTotp, long matchedStep) {
        CompletableFuture.supplyAsync(() -> {
            String salt = CryptoUtil.generateSalt();
            String hash = CryptoUtil.hashPin(rawPin, salt);
            return new String[]{salt, hash};
        }).thenAccept(pair -> Bukkit.getScheduler().runTask(plugin, () -> {
            if (!p.isOnline()) return;
            rec.pinSalt = pair[0];
            rec.pinHash = pair[1];
            // Strictly mutually exclusive: clear any TOTP state when switching to PIN
            rec.totpEnabled = false;
            rec.totpSecret = "";
            rec.pendingTotpSecret = "";
            rec.pendingTotpReplacesPin = false;
            if (matchedStep > 0) rec.lastTotpStep = matchedStep;

            plugin.getAuth().unlockSession(p, rec);
            plugin.getCfg().send(p, disabledTotp ? "auth.setup-pin-replaced-totp" : "auth.setup-pin-success");
            p.resetTitle();
            p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.3f);
            plugin.getAudit().log(AuditLogger.Severity.INFO, "AUTH_SETUP",
                    "Staff/OP " + p.getName() + (disabledTotp
                            ? " switched from TOTP 2FA to PBKDF2 Staff PIN (TOTP disabled)."
                            : " configured PBKDF2 Staff PIN."));
        }));
    }

    private void handleSetupTotp(Player p, OperatorStore.OperatorRecord rec, String mode) {
        if (mode.equals("PIN")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }
        String secret = CryptoUtil.generateTotpSecret();
        rec.pendingTotpSecret = secret;
        boolean replacingPin = rec.hasPin();
        rec.pendingTotpReplacesPin = replacingPin;

        plugin.getCfg().send(p, "auth.setup-totp-secret", "%secret%", secret);
        if (replacingPin) {
            plugin.getCfg().send(p, "auth.setup-totp-replace-pin-warning");
        } else {
            plugin.getCfg().send(p, "auth.setup-totp-confirm");
        }

        if (plugin.getConfig().getBoolean("auth.qr-map-enabled", true)) {
            String issuer = plugin.getConfig().getString("auth.totp-issuer", "OpGuard");
            String uri = CryptoUtil.buildOtpAuthUri(issuer, p.getName(), secret);
            QrCodeGenerator.giveQrMap(plugin, p, uri);
        }
    }

    private void handleConfirmTotp(Player p, OperatorStore.OperatorRecord rec, String mode, String[] args) {
        if (mode.equals("PIN")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }
        if (args.length < 2 || rec.pendingTotpSecret == null || rec.pendingTotpSecret.isEmpty()) {
            plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup totp -> /opsetup confirm <6-digit-code>");
            return;
        }

        // If replacing an active PIN, require explicit confirmation keyword ("confirm" / "yes" / "si") in addition to the valid 6-digit TOTP code!
        boolean replacingPin = rec.hasPin() || rec.pendingTotpReplacesPin;
        if (replacingPin) {
            boolean explicitAck = args.length >= 3 && (args[2].equalsIgnoreCase("confirm")
                    || args[2].equalsIgnoreCase("yes")
                    || args[2].equalsIgnoreCase("si")
                    || args[2].equalsIgnoreCase("replace"));
            if (!explicitAck) {
                plugin.getCfg().send(p, "auth.setup-totp-explicit-confirm-required");
                p.playSound(p.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 1f, 0.8f);
                return;
            }
        }

        long matchedStep = CryptoUtil.verifyTotpAntiReplay(rec.pendingTotpSecret, args[1], -1L);
        if (matchedStep > 0) {
            rec.totpSecret = rec.pendingTotpSecret;
            rec.pendingTotpSecret = "";
            rec.totpEnabled = true;
            rec.lastTotpStep = matchedStep;

            // Strictly mutually exclusive: disable & wipe PIN when activating TOTP 2FA!
            boolean wipedPin = rec.hasPin();
            rec.pinSalt = "";
            rec.pinHash = "";
            rec.pendingPinRaw = "";
            rec.pendingPinExpiresAt = 0L;
            rec.pendingTotpReplacesPin = false;

            plugin.getAuth().unlockSession(p, rec);
            plugin.getCfg().send(p, wipedPin ? "auth.setup-totp-replaced-pin" : "auth.setup-totp-success");
            p.resetTitle();
            p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.3f);
            plugin.getAudit().log(AuditLogger.Severity.INFO, "AUTH_SETUP",
                    "Staff/OP " + p.getName() + (wipedPin
                            ? " enabled RFC 6238 TOTP 2FA (previous Staff PIN automatically disabled)."
                            : " enabled RFC 6238 TOTP 2FA."));
            generateAndSendBackupCodes(p, rec);
        } else {
            plugin.getCfg().send(p, "auth.setup-totp-invalid-code");
            p.playSound(p.getLocation(), Sound.ENTITY_VILLAGER_NO, 1f, 1f);
        }
    }

    private void generateAndSendBackupCodes(Player p, OperatorStore.OperatorRecord rec) {
        List<String> plainCodes = CryptoUtil.generateBackupCodes(6);
        CompletableFuture.supplyAsync(() -> {
            List<String> hashes = new ArrayList<>(plainCodes.size());
            for (String code : plainCodes) {
                hashes.add(CryptoUtil.hashBackupCode(code));
            }
            return hashes;
        }).thenAccept(hashes -> Bukkit.getScheduler().runTask(plugin, () -> {
            rec.backupCodeHashes = new ArrayList<>(hashes);
            plugin.getStore().saveAsync();
            if (!p.isOnline()) return;
            plugin.getCfg().send(p, "auth.backup-header");
            for (String c : plainCodes) {
                p.sendMessage(" §8• §e§l" + c);
            }
        }));
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        if (args.length == 1) {
            String pref = args[0].toLowerCase(Locale.ROOT);
            return List.of("pin", "totp", "confirm", "confirm-pin", "backup").stream()
                    .filter(s -> s.startsWith(pref)).toList();
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("confirm")) {
            return List.of("confirm");
        }
        return List.of();
    }
}
