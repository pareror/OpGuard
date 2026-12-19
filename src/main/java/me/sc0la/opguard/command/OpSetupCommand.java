package me.sc0la.opguard.command;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.auth.AuthSessionManager;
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
            p.sendMessage(plugin.getCfg().rawMsg("unknown-command-mask"));
            return true;
        }

        OperatorStore.OperatorRecord rec = plugin.getStore().getOrCreate(p.getUniqueId(), p.getName());
        String mode = plugin.getAuth().getAuthMode();

        // Must authenticate FIRST if already configured and currently in login Quarantine!
        if (rec.hasConfiguredForMode(mode) && plugin.getAuth().isAuthQuarantined(p.getUniqueId())) {
            plugin.getCfg().send(p, "auth.quarantined-action");
            return true;
        }

        if (args.length < 1) {
            plugin.getCfg().send(p, "invalid-usage", "%usage%",
                    "/opsetup <pin <4-16 chars> | totp | accept | confirm <6-digit> | confirm-pin <old> | cancel | backup>");
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "cancel" -> {
                if (!plugin.getAuth().isInSetupWizard(p.getUniqueId())) {
                    plugin.getCfg().send(p, "auth.wizard-none");
                } else {
                    plugin.getAuth().cancelWizard(p, rec);
                }
            }
            case "pin" -> handleSetupPin(p, rec, mode, args);
            case "confirm-pin" -> handleConfirmPin(p, rec, mode, args);
            case "totp" -> handleSetupTotp(p, rec, mode);
            case "accept" -> handleAcceptTotpReplace(p, rec, mode);
            case "confirm" -> handleConfirmTotp(p, rec, mode, args);
            case "backup" -> {
                if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
                    plugin.getAuth().sendWizardReminder(p);
                    return true;
                }
                generateAndSendBackupCodes(p, rec);
            }
            default -> plugin.getCfg().send(p, "invalid-usage", "%usage%",
                    "/opsetup <pin <newPin> | totp | accept | confirm <6-digit> | confirm-pin <old> | cancel | backup>");
        }
        return true;
    }

    // --- PIN Setup / Change / Switch from TOTP ---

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

        // Case 1: TOTP 2FA is active -> enter Wizard Lock and require current 6-digit Authenticator code!
        if (rec.hasTotp()) {
            rec.pendingPinRaw = rawPin;
            rec.pendingPinExpiresAt = System.currentTimeMillis() + 180_000L;
            plugin.getAuth().startWizard(p, rec, AuthSessionManager.WizardStep.PIN_VERIFY_OLD_TOTP);
            sendWizardBox(p, "auth.wizard-chat-pin-totp");
            p.playSound(p.getLocation(), Sound.BLOCK_NOTE_BLOCK_PLING, 1f, 0.8f);
            return;
        }

        // Case 2: Existing PIN is already active -> enter Wizard Lock and require current PIN verification!
        if (rec.hasPin()) {
            rec.pendingPinRaw = rawPin;
            rec.pendingPinExpiresAt = System.currentTimeMillis() + 180_000L;
            plugin.getAuth().startWizard(p, rec, AuthSessionManager.WizardStep.PIN_VERIFY_OLD_PIN);
            sendWizardBox(p, "auth.wizard-chat-pin-old");
            p.playSound(p.getLocation(), Sound.BLOCK_NOTE_BLOCK_PLING, 1f, 0.8f);
            return;
        }

        // Case 3: First-time PIN setup -> apply directly!
        applyPinAsync(p, rec, rawPin, false, -1L);
    }

    private void handleConfirmPin(Player p, OperatorStore.OperatorRecord rec, String mode, String[] args) {
        if (mode.equals("TOTP")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }
        var ws = plugin.getAuth().getWizard(p.getUniqueId());
        if (ws == null || rec.pendingPinRaw == null || rec.pendingPinRaw.isEmpty()
                || System.currentTimeMillis() > rec.pendingPinExpiresAt) {
            rec.pendingPinRaw = "";
            plugin.getCfg().send(p, "auth.setup-pin-no-pending");
            return;
        }
        if (args.length < 2) {
            plugin.getAuth().sendWizardReminder(p);
            return;
        }

        final String verificationInput = args[1];
        final String newPinRaw = rec.pendingPinRaw;

        if (ws.step == AuthSessionManager.WizardStep.PIN_VERIFY_OLD_TOTP && rec.hasTotp()) {
            long matchedStep = CryptoUtil.verifyTotpAntiReplay(rec.totpSecret, verificationInput, rec.lastTotpStep);
            if (matchedStep <= 0) {
                plugin.getCfg().send(p, "auth.setup-totp-invalid-code");
                p.playSound(p.getLocation(), Sound.ENTITY_VILLAGER_NO, 1f, 1f);
                return;
            }
            rec.pendingPinRaw = "";
            rec.pendingPinExpiresAt = 0L;
            applyPinAsync(p, rec, newPinRaw, true, matchedStep);
            return;
        }

        if (ws.step == AuthSessionManager.WizardStep.PIN_VERIFY_OLD_PIN && rec.hasPin()) {
            final String curSalt = rec.pinSalt;
            final String curHash = rec.pinHash;
            CompletableFuture.supplyAsync(() -> CryptoUtil.verifyPin(verificationInput, curSalt, curHash))
                    .thenAccept(valid -> Bukkit.getScheduler().runTask(plugin, () -> {
                        if (!p.isOnline()) return;
                        if (!valid) {
                            plugin.getCfg().send(p, "auth.setup-pin-old-invalid");
                            p.playSound(p.getLocation(), Sound.ENTITY_VILLAGER_NO, 1f, 1f);
                            return;
                        }
                        rec.pendingPinRaw = "";
                        rec.pendingPinExpiresAt = 0L;
                        applyPinAsync(p, rec, newPinRaw, false, -1L);
                    }));
            return;
        }

        plugin.getCfg().send(p, "auth.setup-pin-no-pending");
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
            p.sendTitle(plugin.getCfg().rawMsg("auth.wizard-done-title"),
                    plugin.getCfg().rawMsg(disabledTotp ? "auth.wizard-done-pin-replaced" : "auth.wizard-done-pin"),
                    5, 50, 15);
            p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.3f);
            plugin.getAudit().log(AuditLogger.Severity.INFO, "AUTH_SETUP",
                    "Staff/OP " + p.getName() + (disabledTotp
                            ? " switched from TOTP 2FA to PBKDF2 Staff PIN (TOTP disabled)."
                            : " configured PBKDF2 Staff PIN."));
        }));
    }

    // --- TOTP 2FA Guided 2-Step Wizard ---

    private void handleSetupTotp(Player p, OperatorStore.OperatorRecord rec, String mode) {
        if (mode.equals("PIN")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }

        // Step 1 (if PIN is active): lock player in Setup Wizard and require explicit `/opsetup accept` BEFORE issuing QR!
        if (rec.hasPin()) {
            rec.pendingTotpReplacesPin = true;
            rec.pendingTotpSecret = "";
            plugin.getAuth().startWizard(p, rec, AuthSessionManager.WizardStep.TOTP_CONFIRM_REPLACE);
            sendWizardBox(p, "auth.wizard-chat-totp-replace");
            p.playSound(p.getLocation(), Sound.BLOCK_NOTE_BLOCK_PLING, 1f, 0.8f);
            return;
        }

        // No existing PIN: go straight to Step 2 (issue QR Map & lock player in verification Wizard!)
        rec.pendingTotpReplacesPin = false;
        issueQrAndStartVerifyWizard(p, rec);
    }

    private void handleAcceptTotpReplace(Player p, OperatorStore.OperatorRecord rec, String mode) {
        if (mode.equals("PIN")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }
        var ws = plugin.getAuth().getWizard(p.getUniqueId());
        if (ws == null || ws.step != AuthSessionManager.WizardStep.TOTP_CONFIRM_REPLACE) {
            plugin.getCfg().send(p, "auth.wizard-none");
            return;
        }
        issueQrAndStartVerifyWizard(p, rec);
    }

    private void issueQrAndStartVerifyWizard(Player p, OperatorStore.OperatorRecord rec) {
        String secret = CryptoUtil.generateTotpSecret();
        rec.pendingTotpSecret = secret;
        plugin.getAuth().startWizard(p, rec, AuthSessionManager.WizardStep.TOTP_VERIFY_CODE);

        if (plugin.getConfig().getBoolean("auth.qr-map-enabled", true)) {
            String issuer = plugin.getConfig().getString("auth.totp-issuer", "OpGuard");
            String uri = CryptoUtil.buildOtpAuthUri(issuer, p.getName(), secret);
            QrCodeGenerator.giveQrMap(plugin, p, uri);
        }

        p.sendMessage("§8§m----------------------------------------");
        plugin.getCfg().send(p, "auth.setup-totp-secret", "%secret%", secret);
        plugin.getCfg().send(p, "auth.wizard-chat-totp-verify");
        p.sendMessage("§8§m----------------------------------------");
        p.playSound(p.getLocation(), Sound.ENTITY_EXPERIENCE_ORB_PICKUP, 1f, 1.2f);
    }

    private void handleConfirmTotp(Player p, OperatorStore.OperatorRecord rec, String mode, String[] args) {
        if (mode.equals("PIN")) {
            plugin.getCfg().send(p, "auth.mode-disallowed", "%mode%", mode);
            return;
        }
        var ws = plugin.getAuth().getWizard(p.getUniqueId());
        if (ws != null && ws.step == AuthSessionManager.WizardStep.TOTP_CONFIRM_REPLACE) {
            plugin.getAuth().sendWizardReminder(p);
            return;
        }
        if (args.length < 2 || rec.pendingTotpSecret == null || rec.pendingTotpSecret.isEmpty()) {
            plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opsetup totp -> /opsetup confirm <6-digit-code>");
            return;
        }

        long matchedStep = CryptoUtil.verifyTotpAntiReplay(rec.pendingTotpSecret, args[1], -1L);
        if (matchedStep > 0) {
            rec.totpSecret = rec.pendingTotpSecret;
            rec.pendingTotpSecret = "";
            rec.totpEnabled = true;
            rec.lastTotpStep = matchedStep;

            // Strictly mutually exclusive: wipe & disable PIN when TOTP 2FA activates!
            boolean wipedPin = rec.hasPin();
            rec.pinSalt = "";
            rec.pinHash = "";
            rec.pendingPinRaw = "";
            rec.pendingPinExpiresAt = 0L;
            rec.pendingTotpReplacesPin = false;

            plugin.getAuth().unlockSession(p, rec);
            plugin.getCfg().send(p, wipedPin ? "auth.setup-totp-replaced-pin" : "auth.setup-totp-success");
            p.sendTitle(plugin.getCfg().rawMsg("auth.wizard-done-title"),
                    plugin.getCfg().rawMsg(wipedPin ? "auth.wizard-done-totp-replaced" : "auth.wizard-done-totp"),
                    5, 60, 15);
            p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.3f);
            plugin.getAudit().log(AuditLogger.Severity.INFO, "AUTH_SETUP",
                    "Staff/OP " + p.getName() + (wipedPin
                            ? " enabled RFC 6238 TOTP 2FA (previous Staff PIN automatically disabled)."
                            : " enabled RFC 6238 TOTP 2FA."));
            generateAndSendBackupCodes(p, rec);
        } else {
            plugin.getCfg().send(p, "auth.setup-totp-invalid-code");
            me.sc0la.opguard.util.CompatUtil.sendActionBar(p,
                    plugin.getCfg().rawMsg("auth.wizard-badcode-title") + " §8| " + plugin.getCfg().rawMsg("auth.wizard-badcode-subtitle"));
            p.playSound(p.getLocation(), Sound.ENTITY_VILLAGER_NO, 1f, 1f);
        }
    }

    private void sendWizardBox(Player p, String msgKey) {
        p.sendMessage("§8§m----------------------------------------");
        plugin.getCfg().send(p, msgKey);
        p.sendMessage("§8§m----------------------------------------");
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
            return List.of("pin", "totp", "accept", "confirm", "confirm-pin", "cancel", "backup").stream()
                    .filter(s -> s.startsWith(pref)).toList();
        }
        return List.of();
    }
}
