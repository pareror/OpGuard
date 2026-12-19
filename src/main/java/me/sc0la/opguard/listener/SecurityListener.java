package me.sc0la.opguard.listener;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.auth.QrCodeGenerator;
import me.sc0la.opguard.storage.AuditLogger;
import me.sc0la.opguard.util.CompatUtil;
import org.bukkit.Bukkit;
import org.bukkit.command.BlockCommandSender;
import org.bukkit.entity.Player;
import org.bukkit.entity.minecart.CommandMinecart;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.block.SignChangeEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryCreativeEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.*;
import org.bukkit.event.server.ServerCommandEvent;
import org.bukkit.inventory.EquipmentSlot;
import org.bukkit.inventory.ItemStack;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class SecurityListener implements Listener {
    private final OpGuardPlugin plugin;
    private static final Set<String> AUTH_ALLOWED_CMDS = Set.of("opauth", "2fa", "staffauth", "opsetup");
    private static final Set<String> CMD_BLOCK_FORBIDDEN = Set.of("op", "deop", "tempop", "opguard", "og");

    public SecurityListener(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    // --- Join / Quit / WorldChange ---

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onJoin(PlayerJoinEvent e) {
        Player p = e.getPlayer();
        if (plugin.getSecurity().auditPlayer(p, "JOIN")) return;
        plugin.getAuth().evaluateOnJoin(p);
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        plugin.getAuth().clearOnQuit(e.getPlayer());
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onWorldChange(PlayerChangedWorldEvent e) {
        plugin.getSecurity().auditPlayer(e.getPlayer(), "WORLD_CHANGE");
    }

    // --- Command Guard (Anti-Namespace + Anti-/execute + Anti-CommandBlock + Quarantine) ---

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = false)
    public void onPlayerCommand(PlayerCommandPreprocessEvent e) {
        Player p = e.getPlayer();
        List<String> allCmds = CompatUtil.extractAllBaseCommands(e.getMessage());
        if (allCmds.isEmpty()) return;
        String base = allCmds.get(0);

        // 1. Real-time OP audit before any command executes
        if (plugin.getSecurity().auditPlayer(p, "COMMAND:/" + base)) {
            e.setCancelled(true);
            return;
        }

        // 2. Quarantine Freeze / Setup Wizard Lock check (allow ONLY auth/setup commands)
        if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
            if (!AUTH_ALLOWED_CMDS.contains(base) || allCmds.size() > 1) {
                e.setCancelled(true);
                if (plugin.getAuth().isInSetupWizard(p.getUniqueId())) {
                    plugin.getAuth().sendWizardReminder(p);
                } else {
                    plugin.getCfg().send(p, "auth.quarantined-action");
                }
            }
            return;
        }

        // 2b. Native Unknown-Command Fallback Passthrough:
        // If an unauthorized player runs OpGuard's internal commands (/opguard, /opauth, /opsetup, /oplock),
        // rewrite to a non-existent command so the server's OWN unknown-command handler (CommandWhitelist,
        // spigot.yml messages.unknown-command, CMI, or vanilla client locale) responds identically!
        if (base.equals("opguard") || base.equals("og")) {
            boolean isAdmin = plugin.getSecurity().canUsePrivileged(p) || p.hasPermission("opguard.admin");
            if (!isAdmin) {
                e.setMessage("/__opguard_unknown_cmd__");
                return;
            }
        }
        if (AUTH_ALLOWED_CMDS.contains(base) || base.equals("oplock")) {
            if (!plugin.getAuth().isProtectedStaff(p)) {
                e.setMessage("/__opguard_unknown_cmd__");
                return;
            }
        }

        // 3. Intercept namespaced /minecraft:op, /bukkit:op, /essentials:op AND /execute ... run op!
        if (base.equals("op") || base.equals("deop")) {
            String raw = e.getMessage().trim();
            String firstToken = raw.split("\\s+")[0].toLowerCase(Locale.ROOT);
            if (firstToken.contains(":")) {
                e.setCancelled(true);
                String rest = raw.length() > firstToken.length() ? raw.substring(firstToken.length()) : "";
                p.performCommand(base + rest);
                return;
            }
        }
        if (allCmds.size() > 1) {
            for (int i = 1; i < allCmds.size(); i++) {
                String sub = allCmds.get(i);
                if (CMD_BLOCK_FORBIDDEN.contains(sub)) {
                    e.setCancelled(true);
                    plugin.getCfg().send(p, "guard.blocked-command");
                    plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "EXECUTE_BYPASS_ATTEMPT",
                            p.getName() + " attempted /execute privilege bypass: " + e.getMessage());
                    plugin.getWebhook().sendAlert("blocked-command", AuditLogger.Severity.CRITICAL,
                            "Privilege Bypass via /execute Blocked",
                            "**Player:** `" + p.getName() + "`\n**Command:** `" + e.getMessage() + "`");
                    return;
                }
            }
        }

        // 4. Configurable Blocked Commands (checks BOTH primary and /execute ... run subcommands!)
        if (plugin.getConfig().getBoolean("command-guard.enabled", true)) {
            var blocked = plugin.getCfg().getBlockedCommands();
            boolean hit = allCmds.stream().anyMatch(blocked::contains);
            if (hit) {
                boolean opBypass = plugin.getConfig().getBoolean("command-guard.op-bypass", false)
                        && plugin.getSecurity().canUsePrivileged(p);
                boolean permBypass = p.isPermissionSet("opguard.bypass.commands") && p.hasPermission("opguard.bypass.commands");
                if (!opBypass && !permBypass) {
                    e.setCancelled(true);
                    plugin.getCfg().send(p, "guard.blocked-command");
                    plugin.getAudit().log(AuditLogger.Severity.WARN, "BLOCKED_COMMAND",
                            p.getName() + " attempted blocked command: " + e.getMessage());
                    plugin.getWebhook().sendAlert("blocked-command", AuditLogger.Severity.WARN,
                            "Blocked Command Attempt",
                            "**Player:** `" + p.getName() + "`\n**Command:** `" + e.getMessage() + "`");
                }
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onServerCommand(ServerCommandEvent e) {
        if (!plugin.getConfig().getBoolean("security.block-command-block-op", true)) return;
        boolean isCommandBlock = (e.getSender() instanceof BlockCommandSender) || (e.getSender() instanceof CommandMinecart);
        if (!isCommandBlock) return;
        List<String> allCmds = CompatUtil.extractAllBaseCommands(e.getCommand());
        for (String c : allCmds) {
            if (CMD_BLOCK_FORBIDDEN.contains(c)) {
                e.setCancelled(true);
                plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "CMD_BLOCK_EXPLOIT",
                        "Blocked CommandBlock attempt (including /execute chain): " + e.getCommand());
                plugin.getWebhook().sendAlert("blocked-command", AuditLogger.Severity.CRITICAL,
                        "Command Block Privilege Attempt Blocked",
                        "**Sender:** `" + e.getSender().getName() + "`\n**Command:** `" + e.getCommand() + "`");
                return;
            }
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onCommandSend(PlayerCommandSendEvent e) {
        Player p = e.getPlayer();

        // 1. Always hide OpGuard staff/auth commands from players who are NOT protected staff or authorized admins!
        boolean isProtected = plugin.getAuth().isProtectedStaff(p);
        boolean verifiedOp = plugin.getSecurity().canUsePrivileged(p);
        boolean isAdmin = verifiedOp || p.hasPermission("opguard.admin");
        boolean canOp = verifiedOp || p.hasPermission("opguard.op");
        boolean canDeop = verifiedOp || p.hasPermission("opguard.deop");
        boolean canTempOp = verifiedOp || p.hasPermission("opguard.tempop");

        e.getCommands().removeIf(raw -> {
            String base = CompatUtil.normalizeBaseCommand(raw);
            if (!isProtected && AUTH_ALLOWED_CMDS.contains(base)) return true;
            if (!isProtected && base.equals("oplock")) return true;
            if (!isAdmin && (base.equals("opguard") || base.equals("og"))) return true;
            if (!canOp && base.equals("op")) return true;
            if (!canDeop && base.equals("deop")) return true;
            if (!canTempOp && base.equals("tempop")) return true;
            return false;
        });

        // 2. Hide configured blocked commands from Tab-Complete
        if (!plugin.getConfig().getBoolean("command-guard.enabled", true)) return;
        if (!plugin.getConfig().getBoolean("command-guard.hide-from-tab-complete", true)) return;
        boolean opBypass = plugin.getConfig().getBoolean("command-guard.op-bypass", false)
                && plugin.getSecurity().canUsePrivileged(p);
        boolean permBypass = p.isPermissionSet("opguard.bypass.commands") && p.hasPermission("opguard.bypass.commands");
        if (opBypass || permBypass) return;

        var blocked = plugin.getCfg().getBlockedCommands();
        e.getCommands().removeIf(cmd -> blocked.contains(CompatUtil.normalizeBaseCommand(cmd)));
    }

    // --- Full Zero-Privilege Quarantine Event Lockdown ---

    @EventHandler(priority = EventPriority.LOWEST)
    public void onMove(PlayerMoveEvent e) {
        if (!plugin.getConfig().getBoolean("auth.quarantine-freeze", true)) return;
        if (!plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) return;
        if (e.getTo() == null) return;
        if (e.getFrom().getX() != e.getTo().getX()
                || e.getFrom().getY() != e.getTo().getY()
                || e.getFrom().getZ() != e.getTo().getZ()) {
            e.setTo(e.getFrom().setDirection(e.getTo().getDirection()));
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onGameModeChange(PlayerGameModeChangeEvent e) {
        // Blocks F3+N / F3+F4 switcher packets during quarantine!
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) {
            e.setCancelled(true);
            plugin.getCfg().send(e.getPlayer(), "auth.quarantined-action");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPortal(PlayerPortalEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onTeleport(PlayerTeleportEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) {
            PlayerTeleportEvent.TeleportCause cause = e.getCause();
            if (cause != PlayerTeleportEvent.TeleportCause.PLUGIN
                    && cause != PlayerTeleportEvent.TeleportCause.UNKNOWN) {
                e.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onSwapHand(PlayerSwapHandItemsEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteractEntity(PlayerInteractEntityEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteractAtEntity(PlayerInteractAtEntityEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBookEdit(PlayerEditBookEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onSignChange(SignChangeEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBreak(BlockBreakEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) {
            e.setCancelled(true);
            plugin.getCfg().send(e.getPlayer(), "auth.quarantined-action");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlace(BlockPlaceEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) {
            e.setCancelled(true);
            plugin.getCfg().send(e.getPlayer(), "auth.quarantined-action");
            return;
        }
        checkItemViolation(e.getPlayer(), e.getItemInHand(), () -> {
            e.setCancelled(true);
            if (plugin.getConfig().getBoolean("item-guard.remove-illegal-items", true)) {
                if (e.getHand() == EquipmentSlot.OFF_HAND) {
                    e.getPlayer().getInventory().setItemInOffHand(null);
                } else {
                    e.getPlayer().getInventory().setItemInMainHand(null);
                }
            }
        });
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteract(PlayerInteractEvent e) {
        Player p = e.getPlayer();
        if (plugin.getSecurity().auditPlayer(p, "INTERACT")) {
            e.setCancelled(true);
            return;
        }
        if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
            return;
        }
        checkItemViolation(p, e.getItem(), () -> {
            e.setCancelled(true);
            if (plugin.getConfig().getBoolean("item-guard.remove-illegal-items", true)) {
                if (e.getHand() == EquipmentSlot.OFF_HAND) {
                    p.getInventory().setItemInOffHand(null);
                } else {
                    p.getInventory().setItemInMainHand(null);
                }
            }
        });
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onHeldChange(PlayerItemHeldEvent e) {
        Player p = e.getPlayer();
        ItemStack next = p.getInventory().getItem(e.getNewSlot());
        checkItemViolation(p, next, () -> {
            if (plugin.getConfig().getBoolean("item-guard.remove-illegal-items", true)) {
                p.getInventory().setItem(e.getNewSlot(), null);
            }
        });
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryClick(InventoryClickEvent e) {
        if (!(e.getWhoClicked() instanceof Player p)) return;
        if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
            return;
        }
        // Prevent moving temporary QR Map into chests/containers
        if (QrCodeGenerator.isQrMap(plugin, e.getCurrentItem()) || QrCodeGenerator.isQrMap(plugin, e.getCursor())) {
            if (e.getClickedInventory() != null && e.getClickedInventory() != p.getInventory()) {
                e.setCancelled(true);
                return;
            }
        }
        checkItemViolation(p, e.getCurrentItem(), () -> {
            e.setCancelled(true);
            if (plugin.getConfig().getBoolean("item-guard.remove-illegal-items", true)) {
                e.setCurrentItem(null);
            }
        });
        checkItemViolation(p, e.getCursor(), () -> {
            e.setCancelled(true);
            if (plugin.getConfig().getBoolean("item-guard.remove-illegal-items", true)) {
                e.setCursor(null);
            }
        });
        if (e.getHotbarButton() >= 0) {
            ItemStack hotbarItem = p.getInventory().getItem(e.getHotbarButton());
            checkItemViolation(p, hotbarItem, () -> {
                e.setCancelled(true);
                if (plugin.getConfig().getBoolean("item-guard.remove-illegal-items", true)) {
                    p.getInventory().setItem(e.getHotbarButton(), null);
                }
            });
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryCreative(InventoryCreativeEvent e) {
        if (!(e.getWhoClicked() instanceof Player p)) return;
        if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
            return;
        }
        checkItemViolation(p, e.getCursor(), () -> {
            e.setCancelled(true);
            e.setCursor(null);
        });
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryDrag(InventoryDragEvent e) {
        if (e.getWhoClicked() instanceof Player p && plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryOpen(InventoryOpenEvent e) {
        if (e.getPlayer() instanceof Player p && plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDrop(PlayerDropItemEvent e) {
        if (plugin.getAuth().isQuarantined(e.getPlayer().getUniqueId())) {
            e.setCancelled(true);
            return;
        }
        if (QrCodeGenerator.isQrMap(plugin, e.getItemDrop().getItemStack())) {
            e.getItemDrop().remove(); // Clean up temporary QR Map immediately if dropped
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPickup(EntityPickupItemEvent e) {
        if (!(e.getEntity() instanceof Player p)) return;
        if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
            return;
        }
        checkItemViolation(p, e.getItem().getItemStack(), () -> {
            e.setCancelled(true);
            if (plugin.getConfig().getBoolean("item-guard.remove-illegal-items", true)) {
                e.getItem().remove();
            }
        });
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamageByEntity(EntityDamageByEntityEvent e) {
        if (e.getDamager() instanceof Player p && plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamageTaken(EntityDamageEvent e) {
        // Protect quarantined staff from dying while frozen
        if (e.getEntity() instanceof Player p && plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
        }
    }

    // --- Chat Quarantine + Optional Word Filter ---

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onChat(AsyncPlayerChatEvent e) {
        Player p = e.getPlayer();
        if (plugin.getAuth().isQuarantined(p.getUniqueId())) {
            e.setCancelled(true);
            if (plugin.getAuth().isInSetupWizard(p.getUniqueId())) {
                Bukkit.getScheduler().runTask(plugin, () -> plugin.getAuth().sendWizardReminder(p));
            } else {
                plugin.getCfg().send(p, "auth.quarantined-action");
            }
            return;
        }
        if (p.isOp() && !plugin.getStore().isAllowedOp(p.getUniqueId())) {
            e.setCancelled(true);
            Bukkit.getScheduler().runTask(plugin, () -> plugin.getSecurity().auditPlayer(p, "CHAT"));
            return;
        }

        if (!plugin.getConfig().getBoolean("chat-filter.enabled", false)) return;
        boolean opBypass = plugin.getConfig().getBoolean("chat-filter.op-bypass", true) && p.isOp();
        boolean permBypass = p.isPermissionSet("opguard.bypass.chat") && p.hasPermission("opguard.bypass.chat");
        if (opBypass || permBypass) return;

        String msg = e.getMessage().toLowerCase(Locale.ROOT);
        for (String word : plugin.getCfg().getBannedWords()) {
            if (Pattern.compile("(?i)\\b" + Pattern.quote(word) + "\\b").matcher(msg).find()) {
                e.setCancelled(true);
                plugin.getCfg().send(p, "guard.blocked-word");
                return;
            }
        }
    }

    private void checkItemViolation(Player p, ItemStack item, Runnable onViolated) {
        if (!plugin.getSecurity().isIllegalItem(item)) return;
        if (plugin.getSecurity().canUsePrivileged(p)) return;
        if (p.isPermissionSet("opguard.bypass.items") && p.hasPermission("opguard.bypass.items")) return;

        onViolated.run();
        plugin.getCfg().send(p, "guard.illegal-item");
        plugin.getAudit().log(AuditLogger.Severity.WARN, "ILLEGAL_ITEM",
                "Stripped illegal item " + item.getType() + " from " + p.getName());
        plugin.getWebhook().sendAlert("illegal-item", AuditLogger.Severity.WARN,
                "Illegal OP Item Removed",
                "**Player:** `" + p.getName() + "`\n**Item:** `" + item.getType() + "`");
    }
}
