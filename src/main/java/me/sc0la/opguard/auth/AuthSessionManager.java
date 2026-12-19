package me.sc0la.opguard.auth;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.command.OpGuardCommand;
import me.sc0la.opguard.storage.AuditLogger;
import me.sc0la.opguard.storage.OperatorStore;
import me.sc0la.opguard.util.CompatUtil;
import org.bukkit.Bukkit;
import org.bukkit.Sound;
import org.bukkit.entity.Player;

import java.net.InetSocketAddress;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

public final class AuthSessionManager {
    private final OpGuardPlugin plugin;
    public enum WizardStep {
        TOTP_CONFIRM_REPLACE,
        TOTP_VERIFY_CODE,
        PIN_VERIFY_OLD_PIN,
        PIN_VERIFY_OLD_TOTP
    }

    public static final class WizardSession {
        public WizardStep step;
        public long deadlineMs;
        public int tickCounter = 0;

        public WizardSession(WizardStep step, long deadlineMs) {
            this.step = step;
            this.deadlineMs = deadlineMs;
        }
    }

    private final Map<UUID, QuarantineState> quarantined = new ConcurrentHashMap<>();
    private final Map<UUID, WizardSession> wizardSessions = new ConcurrentHashMap<>();
    private final Map<UUID, Long> authAttemptCooldown = new ConcurrentHashMap<>();
    private final Map<String, Long> ipLockouts = new ConcurrentHashMap<>();

    public static final class QuarantineState {
        public final long deadlineMs;
        public final boolean needsSetup;

        public QuarantineState(long deadlineMs, boolean needsSetup) {
            this.deadlineMs = deadlineMs;
            this.needsSetup = needsSetup;
        }
    }

    public AuthSessionManager(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    public boolean isAuthQuarantined(UUID uuid) {
        return quarantined.containsKey(uuid);
    }

    public boolean isInSetupWizard(UUID uuid) {
        return wizardSessions.containsKey(uuid);
    }

    public WizardSession getWizard(UUID uuid) {
        return wizardSessions.get(uuid);
    }

    /**
     * True when the player is immobilized either for login authentication OR during an active Setup Wizard.
     */
    public boolean isQuarantined(UUID uuid) {
        return quarantined.containsKey(uuid) || wizardSessions.containsKey(uuid);
    }

    public int getQuarantinedCount() {
        return quarantined.size();
    }

    public void startWizard(Player p, OperatorStore.OperatorRecord rec, WizardStep step) {
        if (plugin.getConfig().getBoolean("auth.suspend-op-during-quarantine", true) && p.isOp()) {
            p.setOp(false);
            p.setAllowFlight(false);
            p.setFlying(false);
            rec.suspendedOp = true;
            plugin.getStore().saveAsync();
        }
        WizardSession ws = new WizardSession(step, System.currentTimeMillis() + 180_000L);
        wizardSessions.put(p.getUniqueId(), ws);
        showWizardOverlay(p, step, true);
    }

    public void exitWizard(Player p, OperatorStore.OperatorRecord rec, boolean restoreOpIfNotQuarantined) {
        wizardSessions.remove(p.getUniqueId());
        QrCodeGenerator.removeQrMaps(plugin, p);
        p.resetTitle();
        if (restoreOpIfNotQuarantined && !isAuthQuarantined(p.getUniqueId()) && rec != null && rec.suspendedOp) {
            rec.suspendedOp = false;
            if (plugin.getStore().isAllowedOp(p.getUniqueId())) {
                p.setOp(true);
            }
            plugin.getStore().saveAsync();
        }
        p.updateCommands();
    }

    public void cancelWizard(Player p, OperatorStore.OperatorRecord rec) {
        if (rec != null) {
            rec.pendingTotpSecret = "";
            rec.pendingTotpReplacesPin = false;
            rec.pendingPinRaw = "";
            rec.pendingPinExpiresAt = 0L;
        }
        exitWizard(p, rec, true);
        plugin.getCfg().send(p, "auth.wizard-cancelled");
        p.playSound(p.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 1f, 0.7f);
    }

    public void sendWizardReminder(Player p) {
        WizardSession ws = wizardSessions.get(p.getUniqueId());
        if (ws == null) {
            plugin.getCfg().send(p, "auth.quarantined-action");
            return;
        }
        String key = switch (ws.step) {
            case TOTP_CONFIRM_REPLACE -> "auth.wizard-chat-totp-replace";
            case TOTP_VERIFY_CODE -> "auth.wizard-chat-totp-verify";
            case PIN_VERIFY_OLD_PIN -> "auth.wizard-chat-pin-old";
            case PIN_VERIFY_OLD_TOTP -> "auth.wizard-chat-pin-totp";
        };
        plugin.getCfg().send(p, key);
    }

    private void showWizardOverlay(Player p, WizardStep step, boolean initial) {
        String prefixKey = switch (step) {
            case TOTP_CONFIRM_REPLACE -> "auth.wizard-totp-replace";
            case TOTP_VERIFY_CODE -> "auth.wizard-totp-verify";
            case PIN_VERIFY_OLD_PIN -> "auth.wizard-pin-old";
            case PIN_VERIFY_OLD_TOTP -> "auth.wizard-pin-totp";
        };
        String actionbar = plugin.getCfg().rawMsg(prefixKey + "-actionbar");
        // Never draw center-screen Title/Subtitle while holding the QR Map (keeps the QR 100% clear for phone scanning!)
        if (step == WizardStep.TOTP_VERIFY_CODE) {
            if (initial) p.resetTitle();
            CompatUtil.sendActionBar(p, actionbar);
            return;
        }
        String title = plugin.getCfg().rawMsg(prefixKey + "-title");
        String subtitle = plugin.getCfg().rawMsg(prefixKey + "-subtitle");
        p.sendTitle(title, subtitle, initial ? 5 : 0, 80, 10);
        CompatUtil.sendActionBar(p, actionbar);
    }

    public void clearOnQuit(Player p) {
        quarantined.remove(p.getUniqueId());
        wizardSessions.remove(p.getUniqueId());
        OperatorStore.OperatorRecord rec = plugin.getStore().get(p.getUniqueId());
        if (rec != null) {
            rec.pendingTotpSecret = "";
            rec.pendingTotpReplacesPin = false;
            rec.pendingPinRaw = "";
            rec.pendingPinExpiresAt = 0L;
        }
        QrCodeGenerator.removeQrMaps(plugin, p);
    }

    public static String getIp(Player p) {
        InetSocketAddress addr = p.getAddress();
        if (addr == null || addr.getAddress() == null) return "unknown";
        return addr.getAddress().getHostAddress();
    }

    public boolean isProtectedStaff(Player p) {
        if (p == null) return false;
        OperatorStore.OperatorRecord rec = plugin.getStore().get(p.getUniqueId());
        if (plugin.getStore().isAllowedOp(p.getUniqueId()) && (p.isOp() || (rec != null && rec.suspendedOp))) {
            return true;
        }
        String protectPerm = plugin.getConfig().getString("auth.protect-permission", "opguard.require-auth");
        return protectPerm != null && !protectPerm.isBlank()
                && p.isPermissionSet(protectPerm) && p.hasPermission(protectPerm);
    }

    public String getAuthMode() {
        return plugin.getConfig().getString("auth.mode", "BOTH").toUpperCase(Locale.ROOT);
    }

    public void evaluateOnJoin(Player p) {
        quarantined.remove(p.getUniqueId());
        if (!plugin.getConfig().getBoolean("auth.enabled", true)) return;
        if (!isProtectedStaff(p)) return;

        UUID uuid = p.getUniqueId();
        String ip = getIp(p);
        long now = System.currentTimeMillis();

        OperatorStore.OperatorRecord rec = plugin.getStore().getOrCreate(uuid, p.getName());
        rec.name = p.getName();

        // 1. Cross-reconnect persistent lockout check (auto-expires cleanly!)
        long ipLockedUntil = ipLockouts.getOrDefault(ip, 0L);
        if (ipLockedUntil > 0 && now >= ipLockedUntil) {
            ipLockouts.remove(ip);
            ipLockedUntil = 0L;
        }
        if (rec.lockoutUntilMs > 0 && now >= rec.lockoutUntilMs) {
            rec.lockoutUntilMs = 0L;
            rec.failedAttempts = 0;
            rec.lastFailedAttemptMs = 0L;
            plugin.getStore().saveAsync();
        }
        long lockedUntil = Math.max(rec.lockoutUntilMs, ipLockedUntil);
        if (lockedUntil > now) {
            long remMin = Math.max(1L, (lockedUntil - now + 59_999L) / 60_000L);
            if (p.isOp() && plugin.getConfig().getBoolean("auth.suspend-op-during-quarantine", true)) {
                p.setOp(false);
                rec.suspendedOp = true;
                plugin.getStore().saveAsync();
            }
            plugin.getAudit().log(AuditLogger.Severity.WARN, "LOCKOUT_BLOCK",
                    "Blocked locked-out Staff/OP " + p.getName() + " from IP " + ip + " (" + remMin + "m remaining)");
            p.kickPlayer(plugin.getCfg().rawMsg("auth.locked-out-kick", "%minutes%", String.valueOf(remMin)));
            return;
        }

        // 1b. Auto-reset stale partial failedAttempts after failed-attempts-reset-minutes
        decayFailedAttemptsIfExpired(rec, now);

        // 2. Check trusted IP session window
        String mode = getAuthMode();
        long sessionHours = plugin.getConfig().getLong("auth.ip-session-hours", 0L);
        if (rec.hasConfiguredForMode(mode)
                && sessionHours > 0
                && ip.equals(rec.trustedIp)
                && rec.sessionExpiresAt > now) {
            // Restore OP if it was suspended on a previous crash/disconnect while locked
            if (rec.suspendedOp && plugin.getStore().isAllowedOp(uuid)) {
                rec.suspendedOp = false;
                p.setOp(true);
                plugin.getStore().saveAsync();
            }
            Bukkit.getScheduler().runTaskLater(plugin, () -> OpGuardCommand.sendFimNotificationIfPending(plugin, p), 15L);
            return;
        }

        // 3. Alert if IP changed from last trusted IP
        if (rec.trustedIp != null && !rec.trustedIp.isEmpty() && !ip.equals(rec.trustedIp)) {
            String alert = plugin.getCfg().rawMsg("guard.alert-new-ip",
                    "%player%", p.getName(), "%ip%", ip);
            plugin.getSecurity().notifyStaff(alert);
            plugin.getAudit().log(AuditLogger.Severity.WARN, "STAFF_NEW_IP",
                    "Staff/OP " + p.getName() + " (" + uuid + ") joined from NEW IP " + ip + " (previous: " + rec.trustedIp + ")");
            plugin.getWebhook().sendAlert("staff-new-ip", AuditLogger.Severity.WARN,
                    "Staff Login From New IP",
                    "**Player:** `" + p.getName() + "`\n**New IP:** `" + ip + "`\n**Previous IP:** `" + rec.trustedIp + "`\nZero-Privilege Quarantine enabled.");
        }

        boolean needsSetup = !rec.hasConfiguredForMode(mode);
        if (needsSetup && !plugin.getConfig().getBoolean("auth.require-setup-on-join", true)) {
            if (rec.suspendedOp && plugin.getStore().isAllowedOp(uuid)) {
                rec.suspendedOp = false;
                p.setOp(true);
                plugin.getStore().saveAsync();
            }
            Bukkit.getScheduler().runTaskLater(plugin, () -> OpGuardCommand.sendFimNotificationIfPending(plugin, p), 15L);
            return;
        }

        enterQuarantine(p, rec, needsSetup);
    }

    public void manualLock(Player p) {
        if (!isProtectedStaff(p)) {
            plugin.getCfg().send(p, "no-permission");
            return;
        }
        OperatorStore.OperatorRecord rec = plugin.getStore().getOrCreate(p.getUniqueId(), p.getName());
        rec.sessionExpiresAt = 0L; // expire trusted IP session
        boolean needsSetup = !rec.hasConfiguredForMode(getAuthMode());
        enterQuarantine(p, rec, needsSetup);
        plugin.getCfg().send(p, "auth.locked-manual");
        plugin.getAudit().log(AuditLogger.Severity.INFO, "MANUAL_LOCK",
                "Staff/OP " + p.getName() + " manually locked session.");
    }

    private void enterQuarantine(Player p, OperatorStore.OperatorRecord rec, boolean needsSetup) {
        // Zero-Privilege Quarantine: temporarily revoke OP until verified!
        if (plugin.getConfig().getBoolean("auth.suspend-op-during-quarantine", true) && p.isOp()) {
            p.setOp(false);
            p.setAllowFlight(false);
            p.setFlying(false);
            rec.suspendedOp = true;
            plugin.getStore().saveAsync();
        }

        long timeoutSec = plugin.getConfig().getLong("auth.timeout-seconds", 60L);
        long deadline = timeoutSec > 0 ? System.currentTimeMillis() + timeoutSec * 1000L : Long.MAX_VALUE;
        quarantined.put(p.getUniqueId(), new QuarantineState(deadline, needsSetup));
        p.updateCommands();

        String mode = getAuthMode();
        String hint = switch (mode) {
            case "PIN" -> "/opsetup pin <4-16 chars>";
            case "TOTP" -> "/opsetup totp";
            default -> "/opsetup pin <4-16 chars> | /opsetup totp";
        };

        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (!p.isOnline() || !isQuarantined(p.getUniqueId())) return;
            if (needsSetup) {
                plugin.getCfg().send(p, "auth.setup-required", "%hint%", hint);
                p.sendTitle(plugin.getCfg().rawMsg("auth.title-setup"),
                        plugin.getCfg().rawMsg("auth.subtitle-setup"), 5, 60, 15);
            } else {
                plugin.getCfg().send(p, "auth.auth-required", "%seconds%", String.valueOf(timeoutSec));
                p.sendTitle(plugin.getCfg().rawMsg("auth.title-locked"),
                        plugin.getCfg().rawMsg("auth.subtitle-locked"), 5, 60, 15);
            }
            p.playSound(p.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 1f, 0.8f);
        }, 5L);
    }

    public void attemptAuthenticateAsync(Player p, String input) {
        UUID uuid = p.getUniqueId();
        QuarantineState st = quarantined.get(uuid);
        if (st == null) {
            plugin.getCfg().send(p, "auth.already-authenticated");
            return;
        }
        OperatorStore.OperatorRecord rec = plugin.getStore().get(uuid);
        String mode = getAuthMode();
        if (rec == null || !rec.hasConfiguredForMode(mode)) {
            plugin.getCfg().send(p, "auth.setup-required", "%hint%", "/opsetup");
            return;
        }

        // Per-player rate limit (1.5s) to prevent PBKDF2 spam
        long now = System.currentTimeMillis();
        long prev = authAttemptCooldown.getOrDefault(uuid, 0L);
        if (now - prev < 1500L) {
            plugin.getCfg().send(p, "auth.rate-limited");
            return;
        }
        authAttemptCooldown.put(uuid, now);

        // Snapshot credentials for off-thread verification
        final String salt = rec.pinSalt;
        final String hash = rec.pinHash;
        final boolean hasPin = rec.hasPin();
        final boolean hasTotp = rec.hasTotp();
        final String totpSecret = rec.totpSecret;
        final long lastStep = rec.lastTotpStep;
        final var backupSnapshot = java.util.List.copyOf(rec.backupCodeHashes);

        CompletableFuture.supplyAsync(() -> {
            // Strictly mutually exclusive primary auth:
            // If TOTP is active, ONLY TOTP (or Backup Codes) is accepted — NEVER PIN.
            // If TOTP is NOT active and PIN is set, ONLY PIN (or Backup Codes) is accepted.
            if (hasTotp) {
                if (mode.equals("TOTP") || mode.equals("BOTH")) {
                    long matchedStep = CryptoUtil.verifyTotpAntiReplay(totpSecret, input, lastStep);
                    if (matchedStep > 0) return new AuthResult(true, matchedStep, -1);
                }
            } else if (hasPin) {
                if (mode.equals("PIN") || mode.equals("BOTH")) {
                    if (CryptoUtil.verifyPin(input, salt, hash)) return new AuthResult(true, -1L, -1);
                }
            }
            // One-Time Backup Recovery Codes (off main thread!)
            for (int i = 0; i < backupSnapshot.size(); i++) {
                if (CryptoUtil.verifyBackupCode(input, backupSnapshot.get(i))) {
                    return new AuthResult(true, -1L, i);
                }
            }
            return new AuthResult(false, -1L, -1);
        }).thenAccept(result -> Bukkit.getScheduler().runTask(plugin, () -> {
            if (!p.isOnline() || !isQuarantined(uuid)) return;
            if (result.success) {
                if (result.totpStep > 0) rec.lastTotpStep = result.totpStep;
                if (result.backupIndex >= 0 && result.backupIndex < rec.backupCodeHashes.size()) {
                    rec.backupCodeHashes.remove(result.backupIndex);
                    plugin.getCfg().send(p, "auth.backup-used", "%remaining%", String.valueOf(rec.backupCodeHashes.size()));
                    plugin.getAudit().log(AuditLogger.Severity.WARN, "BACKUP_CODE_USED",
                            "Staff/OP " + p.getName() + " unlocked via one-time backup code (remaining: " + rec.backupCodeHashes.size() + ")");
                }
                unlockSession(p, rec);
                plugin.getCfg().send(p, "auth.success", "%player%", p.getName());
                p.resetTitle();
                p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.3f);
                plugin.getAudit().log(AuditLogger.Severity.INFO, "AUTH_SUCCESS",
                        "Staff/OP " + p.getName() + " authenticated from IP " + getIp(p));
            } else {
                handleFailedAttempt(p, rec);
            }
        }));
    }

    private record AuthResult(boolean success, long totpStep, int backupIndex) {}

    private void decayFailedAttemptsIfExpired(OperatorStore.OperatorRecord rec, long now) {
        if (rec.failedAttempts <= 0) return;
        long resetMin = Math.max(1L, plugin.getConfig().getLong("auth.failed-attempts-reset-minutes", 15L));
        if (rec.lastFailedAttemptMs > 0L && (now - rec.lastFailedAttemptMs) >= resetMin * 60_000L) {
            rec.failedAttempts = 0;
            rec.lastFailedAttemptMs = 0L;
            plugin.getStore().saveAsync();
        }
    }

    private void handleFailedAttempt(Player p, OperatorStore.OperatorRecord rec) {
        long now = System.currentTimeMillis();
        decayFailedAttemptsIfExpired(rec, now);

        rec.failedAttempts++;
        rec.lastFailedAttemptMs = now;
        int maxAttempts = plugin.getConfig().getInt("auth.max-failed-attempts", 3);
        int remaining = Math.max(0, maxAttempts - rec.failedAttempts);
        String ip = getIp(p);

        plugin.getAudit().log(AuditLogger.Severity.WARN, "AUTH_FAILED",
                "Failed auth (" + rec.failedAttempts + "/" + maxAttempts + ") for " + p.getName() + " from IP " + ip);

        if (rec.failedAttempts >= maxAttempts) {
            long lockoutMin = Math.max(1L, plugin.getConfig().getLong("auth.lockout-minutes", 15L));
            long until = now + lockoutMin * 60_000L;
            rec.lockoutUntilMs = until;
            rec.failedAttempts = 0;
            rec.lastFailedAttemptMs = 0L;
            ipLockouts.put(ip, until);
            plugin.getStore().saveAsync();
            quarantined.remove(p.getUniqueId());
            QrCodeGenerator.removeQrMaps(plugin, p);

            plugin.getWebhook().sendAlert("auth-failed", AuditLogger.Severity.CRITICAL,
                    "Staff Authentication Lockout (" + lockoutMin + "m)",
                    "**Player:** `" + p.getName() + "`\n**IP:** `" + ip + "`\nExceeded max failed auth attempts (" + maxAttempts + "). Account & IP locked for " + lockoutMin + " minutes.");
            p.kickPlayer(plugin.getCfg().rawMsg("auth.max-attempts-kick"));
        } else {
            plugin.getStore().saveAsync();
            plugin.getCfg().send(p, "auth.failed", "%remaining%", String.valueOf(remaining));
            p.playSound(p.getLocation(), Sound.ENTITY_VILLAGER_NO, 1f, 1f);
        }
    }

    public void unlockSession(Player p, OperatorStore.OperatorRecord rec) {
        quarantined.remove(p.getUniqueId());
        wizardSessions.remove(p.getUniqueId());
        QrCodeGenerator.removeQrMaps(plugin, p);
        rec.failedAttempts = 0;
        rec.lastFailedAttemptMs = 0L;
        rec.lockoutUntilMs = 0L;
        rec.trustedIp = getIp(p);
        long hours = Math.max(0L, plugin.getConfig().getLong("auth.ip-session-hours", 0L));
        rec.sessionExpiresAt = hours > 0 ? System.currentTimeMillis() + hours * 3_600_000L : 0L;

        // Restore suspended OP cleanly ONLY if still authorized!
        if (rec.suspendedOp) {
            rec.suspendedOp = false;
            if (plugin.getStore().isAllowedOp(p.getUniqueId())) {
                p.setOp(true);
            }
        }
        plugin.getStore().saveAsync();
        p.updateCommands();
        Bukkit.getScheduler().runTaskLater(plugin, () -> OpGuardCommand.sendFimNotificationIfPending(plugin, p), 10L);
    }

    public void tickOneSecond() {
        long now = System.currentTimeMillis();
        for (var entry : quarantined.entrySet()) {
            Player p = Bukkit.getPlayer(entry.getKey());
            if (p == null || !p.isOnline()) {
                quarantined.remove(entry.getKey());
                continue;
            }
            QuarantineState st = entry.getValue();
            if (st.deadlineMs != Long.MAX_VALUE && now >= st.deadlineMs) {
                quarantined.remove(entry.getKey());
                QrCodeGenerator.removeQrMaps(plugin, p);
                plugin.getAudit().log(AuditLogger.Severity.WARN, "AUTH_TIMEOUT",
                        "Staff/OP " + p.getName() + " timed out during auth from IP " + getIp(p));
                plugin.getWebhook().sendAlert("auth-failed", AuditLogger.Severity.WARN,
                        "Staff Authentication Timed Out",
                        "**Player:** `" + p.getName() + "`\n**IP:** `" + getIp(p) + "`\nKicked after exceeding authentication timeout.");
                p.kickPlayer(plugin.getCfg().rawMsg("auth.timeout-kick"));
                continue;
            }
            if (wizardSessions.containsKey(entry.getKey())) {
                // Wizard overlay handles actionbar/title cleanly while inside setup wizard
                continue;
            }
            if (st.needsSetup) {
                CompatUtil.sendActionBar(p, plugin.getCfg().rawMsg("auth.actionbar-setup"));
            } else {
                long remSec = st.deadlineMs == Long.MAX_VALUE ? 0 : Math.max(1, (st.deadlineMs - now) / 1000L);
                CompatUtil.sendActionBar(p, plugin.getCfg().rawMsg("auth.actionbar-auth", "%seconds%", String.valueOf(remSec)));
            }
        }

        // Tick active Setup Wizards (keep ActionBar + Title alive & auto-cancel after 3m timeout)
        for (var entry : wizardSessions.entrySet()) {
            Player p = Bukkit.getPlayer(entry.getKey());
            if (p == null || !p.isOnline()) {
                wizardSessions.remove(entry.getKey());
                continue;
            }
            WizardSession ws = entry.getValue();
            if (now >= ws.deadlineMs) {
                OperatorStore.OperatorRecord rec = plugin.getStore().get(entry.getKey());
                cancelWizard(p, rec);
                continue;
            }
            ws.tickCounter++;
            String prefixKey = switch (ws.step) {
                case TOTP_CONFIRM_REPLACE -> "auth.wizard-totp-replace";
                case TOTP_VERIFY_CODE -> "auth.wizard-totp-verify";
                case PIN_VERIFY_OLD_PIN -> "auth.wizard-pin-old";
                case PIN_VERIFY_OLD_TOTP -> "auth.wizard-pin-totp";
            };
            CompatUtil.sendActionBar(p, plugin.getCfg().rawMsg(prefixKey + "-actionbar"));
            if (ws.tickCounter % 3 == 0) {
                showWizardOverlay(p, ws.step, false);
            }
        }
    }
}
