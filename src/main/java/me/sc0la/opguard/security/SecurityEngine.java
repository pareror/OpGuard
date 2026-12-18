package me.sc0la.opguard.security;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.auth.AuthSessionManager;
import me.sc0la.opguard.storage.AuditLogger;
import me.sc0la.opguard.storage.OperatorStore;
import me.sc0la.opguard.util.CompatUtil;
import org.bukkit.Bukkit;
import org.bukkit.GameMode;
import org.bukkit.OfflinePlayer;
import org.bukkit.block.Container;
import org.bukkit.enchantments.Enchantment;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.BlockStateMeta;
import org.bukkit.inventory.meta.BundleMeta;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class SecurityEngine {
    private final OpGuardPlugin plugin;
    private final Map<UUID, Long> wildcardCooldown = new ConcurrentHashMap<>();

    public SecurityEngine(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    public boolean canUsePrivileged(Player p) {
        if (p == null) return false;
        return plugin.getStore().isAllowedOp(p.getUniqueId())
                && !plugin.getAuth().isQuarantined(p.getUniqueId());
    }

    public boolean auditPlayer(Player p, String source) {
        if (p == null || !p.isOnline()) return false;
        UUID uuid = p.getUniqueId();
        boolean allowed = plugin.getStore().isAllowedOp(uuid);

        // 1. Unauthorized OP detection
        if (p.isOp() && !allowed) {
            if (plugin.getConfig().getBoolean("security.punish-unauthorized-op.enabled", true)) {
                p.setOp(false);
                if (plugin.getConfig().getBoolean("security.punish-unauthorized-op.set-survival-mode", true)
                        && p.getGameMode() == GameMode.CREATIVE) {
                    p.setGameMode(GameMode.SURVIVAL);
                }
                p.setAllowFlight(false);
                p.setFlying(false);

                String ip = AuthSessionManager.getIp(p);
                plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "UNAUTHORIZED_OP",
                        "Stripped unauthorized OP from " + p.getName() + " (" + uuid + ", IP=" + ip + ") detected via " + source);
                notifyStaff(plugin.getCfg().rawMsg("guard.alert-unauthorized-op",
                        "%player%", p.getName(), "%source%", source));
                plugin.getWebhook().sendAlert("unauthorized-op", AuditLogger.Severity.CRITICAL,
                        "CRITICAL: Unauthorized OP Detected!",
                        "**Player:** `" + p.getName() + "`\n**UUID:** `" + uuid + "`\n**IP:** `" + ip
                                + "`\n**Detected By:** `" + source + "`\nOP status was stripped immediately.");

                dispatchPunishments("security.punish-unauthorized-op.commands", p.getName(), uuid.toString(), ip, source, "");
            }
            return true;
        }

        // 2. Wildcard / Privilege Escalation Guard (with trusted-staff safe-list)
        if (!allowed && !p.isOp() && plugin.getConfig().getBoolean("security.wildcard-guard.enabled", true)) {
            String trustedPerm = plugin.getConfig().getString("security.wildcard-guard.trusted-permission", "opguard.trusted-staff");
            if (trustedPerm != null && !trustedPerm.isBlank()
                    && p.isPermissionSet(trustedPerm) && p.hasPermission(trustedPerm)) {
                return false;
            }
            long now = System.currentTimeMillis();
            if (now - wildcardCooldown.getOrDefault(uuid, 0L) < 15_000L) return false;

            for (String perm : plugin.getCfg().getMonitoredPermissions()) {
                if (p.hasPermission(perm)) {
                    wildcardCooldown.put(uuid, now);
                    String ip = AuthSessionManager.getIp(p);
                    plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "WILDCARD_ESCALATION",
                            "Unverified player " + p.getName() + " (" + uuid + ", IP=" + ip + ") holds monitored permission: " + perm);
                    notifyStaff(plugin.getCfg().rawMsg("guard.alert-wildcard",
                            "%player%", p.getName(), "%perm%", perm));
                    plugin.getWebhook().sendAlert("wildcard-detected", AuditLogger.Severity.CRITICAL,
                            "CRITICAL: Privilege Escalation Detected!",
                            "**Player:** `" + p.getName() + "`\n**IP:** `" + ip + "`\n**Permission:** `" + perm + "`");

                    dispatchPunishments("security.wildcard-guard.commands", p.getName(), uuid.toString(), ip, source, perm);
                    return true;
                }
            }
        }
        return false;
    }

    private void dispatchPunishments(String path, String playerName, String uuid, String ip, String source, String perm) {
        for (String rawCmd : plugin.getConfig().getStringList(path)) {
            String cmd = CompatUtil.color(rawCmd
                    .replace("%player%", playerName)
                    .replace("%uuid%", uuid)
                    .replace("%ip%", ip)
                    .replace("%source%", source)
                    .replace("%perm%", perm));
            Bukkit.dispatchCommand(Bukkit.getConsoleSender(), cmd);
        }
    }

    public void auditAll() {
        long now = System.currentTimeMillis();
        boolean storeChanged = false;

        // 1. Expire TempOPs
        for (OperatorStore.OperatorRecord rec : plugin.getStore().all()) {
            if (rec.tempOpExpiresAt > 0 && now >= rec.tempOpExpiresAt) {
                rec.tempOpExpiresAt = 0L;
                rec.tempOpReason = "";
                rec.suspendedOp = false;
                storeChanged = true;
                if (!rec.whitelisted) {
                    OfflinePlayer ofp = Bukkit.getOfflinePlayer(rec.uuid);
                    if (ofp.isOp()) ofp.setOp(false);
                    Player online = Bukkit.getPlayer(rec.uuid);
                    if (online != null) {
                        plugin.getAuth().clearOnQuit(online);
                        plugin.getCfg().send(online, "tempop.expired", "%player%", rec.name);
                    }
                    plugin.getAudit().log(AuditLogger.Severity.INFO, "TEMPOP_EXPIRED",
                            "Temporary OP expired and revoked for " + rec.name + " (" + rec.uuid + ")");
                    plugin.getWebhook().sendAlert("tempop", AuditLogger.Severity.INFO,
                            "Temporary OP Expired",
                            "**Player:** `" + rec.name + "`\nOP status automatically revoked.");
                }
            }
        }
        if (storeChanged) plugin.getStore().saveAsync();

        // 2. Audit all online players
        for (Player p : Bukkit.getOnlinePlayers()) {
            auditPlayer(p, "PERIODIC_SWEEP");
        }

        // 3. Audit offline ops.json entries for external tampering
        if (plugin.getConfig().getBoolean("security.punish-unauthorized-op.enabled", true)) {
            Set<OfflinePlayer> ops = Bukkit.getOperators();
            for (OfflinePlayer ofp : ops) {
                if (ofp.isOnline()) continue;
                if (!plugin.getStore().isAllowedOp(ofp.getUniqueId())) {
                    ofp.setOp(false);
                    String name = ofp.getName() != null ? ofp.getName() : ofp.getUniqueId().toString();
                    plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "OPS_JSON_TAMPER",
                            "Revoked unauthorized offline OP from ops.json: " + name + " (" + ofp.getUniqueId() + ")");
                    plugin.getWebhook().sendAlert("unauthorized-op", AuditLogger.Severity.CRITICAL,
                            "CRITICAL: Unauthorized Offline OP in ops.json!",
                            "**Player:** `" + name + "`\n**UUID:** `" + ofp.getUniqueId() + "`\nRevoked automatically by periodic ops.json auditor.");
                }
            }
        }
    }

    /**
     * Deep item check: checks material, over-max enchantments, AND nested Shulker/Chest/Bundle contents!
     */
    public boolean isIllegalItem(ItemStack item) {
        return isIllegalItemRecursive(item, 0);
    }

    private boolean isIllegalItemRecursive(ItemStack item, int depth) {
        if (item == null || item.getType().isAir() || depth > 4) return false;
        if (!plugin.getConfig().getBoolean("item-guard.enabled", true)) return false;

        if (plugin.getCfg().getRestrictedMaterials().contains(item.getType())) {
            return true;
        }
        var meta = item.getItemMeta();
        if (meta == null) return false;

        if (plugin.getConfig().getBoolean("item-guard.block-over-max-enchants", true) && meta.hasEnchants()) {
            int maxLvl = plugin.getConfig().getInt("item-guard.max-enchant-level", 10);
            for (Map.Entry<Enchantment, Integer> e : meta.getEnchants().entrySet()) {
                if (e.getValue() > maxLvl) return true;
            }
        }

        if (plugin.getConfig().getBoolean("item-guard.inspect-containers", true)) {
            if (meta instanceof BlockStateMeta bsm && bsm.hasBlockState()) {
                var state = bsm.getBlockState();
                if (state instanceof Container container) {
                    for (ItemStack nested : container.getInventory().getContents()) {
                        if (isIllegalItemRecursive(nested, depth + 1)) return true;
                    }
                }
            }
            if (meta instanceof BundleMeta bm && bm.hasItems()) {
                for (ItemStack nested : bm.getItems()) {
                    if (isIllegalItemRecursive(nested, depth + 1)) return true;
                }
            }
        }
        return false;
    }

    public void notifyStaff(String formattedMessage) {
        String full = plugin.getCfg().rawMsg("prefix") + formattedMessage;
        for (Player p : Bukkit.getOnlinePlayers()) {
            if (p.hasPermission("opguard.notify")) {
                p.sendMessage(full);
            }
        }
    }
}
