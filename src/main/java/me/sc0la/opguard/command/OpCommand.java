package me.sc0la.opguard.command;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.storage.AuditLogger;
import me.sc0la.opguard.util.CompatUtil;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.entity.Player;

import java.util.List;
import java.util.UUID;

public final class OpCommand implements TabExecutor {
    private final OpGuardPlugin plugin;

    public OpCommand(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    private boolean canUseOp(CommandSender sender) {
        if (sender instanceof ConsoleCommandSender) return true;
        if (sender instanceof Player p) {
            if (plugin.getAuth().isQuarantined(p.getUniqueId())) return false;
            return plugin.getSecurity().canUsePrivileged(p) || p.hasPermission("opguard.op");
        }
        return sender.hasPermission("opguard.op");
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (!canUseOp(sender)) {
            plugin.getCfg().send(sender, "no-permission");
            return true;
        }
        if (args.length < 1) {
            plugin.getCfg().send(sender, "invalid-usage", "%usage%", "/op <player>");
            return true;
        }

        UUID uuid = CompatUtil.resolveKnownUuid(args[0], plugin.getStore());
        if (uuid == null) {
            plugin.getCfg().send(sender, "player-not-found", "%player%", args[0]);
            return true;
        }

        if (!plugin.getStore().isAllowedOp(uuid)) {
            plugin.getCfg().send(sender, "op.not-whitelisted", "%player%", args[0]);
            plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "BLOCKED_OP_CMD",
                    sender.getName() + " attempted /op on non-whitelisted player " + args[0] + " (" + uuid + ")");
            plugin.getWebhook().sendAlert("unauthorized-op", AuditLogger.Severity.CRITICAL,
                    "Blocked /op Attempt (Not Whitelisted)",
                    "**Sender:** `" + sender.getName() + "`\n**Target:** `" + args[0] + "` (`" + uuid + "`)\nTarget is NOT in the OpGuard verified OP whitelist.");
            return true;
        }

        OfflinePlayer ofp = Bukkit.getOfflinePlayer(uuid);
        String resolvedName = ofp.getName() != null ? ofp.getName() : args[0];
        if (ofp.isOp()) {
            plugin.getCfg().send(sender, "op.already-opped", "%player%", resolvedName);
            return true;
        }

        ofp.setOp(true);
        plugin.getAudit().log(AuditLogger.Severity.INFO, "OP_GRANTED",
                sender.getName() + " opped verified operator " + resolvedName + " (" + uuid + ")");
        plugin.getCfg().send(sender, "op.opped", "%player%", resolvedName);

        Player online = Bukkit.getPlayer(uuid);
        if (online != null) {
            plugin.getAuth().evaluateOnJoin(online);
            online.updateCommands();
        }
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        if (args.length == 1 && canUseOp(sender)) {
            String prefix = args[0].toLowerCase();
            return plugin.getStore().whitelisted().stream()
                    .map(r -> r.name)
                    .filter(n -> n != null && n.toLowerCase().startsWith(prefix))
                    .toList();
        }
        return List.of();
    }
}
