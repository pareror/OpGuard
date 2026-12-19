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

public final class DeOpCommand implements TabExecutor {
    private final OpGuardPlugin plugin;

    public DeOpCommand(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    private boolean canUseDeop(CommandSender sender) {
        if (sender instanceof ConsoleCommandSender) return true;
        if (sender instanceof Player p) {
            if (plugin.getAuth().isQuarantined(p.getUniqueId())) return false;
            return plugin.getSecurity().canUsePrivileged(p) || p.hasPermission("opguard.deop");
        }
        return sender.hasPermission("opguard.deop");
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (!canUseDeop(sender)) {
            plugin.getCfg().send(sender, "no-permission");
            return true;
        }
        if (args.length < 1) {
            plugin.getCfg().send(sender, "invalid-usage", "%usage%", "/deop <player>");
            return true;
        }

        UUID uuid = CompatUtil.resolveKnownUuid(args[0], plugin.getStore());
        if (uuid == null) {
            plugin.getCfg().send(sender, "player-not-found", "%player%", args[0]);
            return true;
        }

        OfflinePlayer ofp = Bukkit.getOfflinePlayer(uuid);
        String resolvedName = ofp.getName() != null ? ofp.getName() : args[0];
        var rec = plugin.getStore().get(uuid);
        boolean wasOp = ofp.isOp() || (rec != null && rec.suspendedOp);
        if (!wasOp) {
            plugin.getCfg().send(sender, "op.not-opped", "%player%", resolvedName);
            return true;
        }

        ofp.setOp(false);
        if (rec != null) {
            rec.suspendedOp = false;
            rec.tempOpExpiresAt = 0L;
            rec.tempOpReason = "";
            plugin.getStore().saveAsync();
        }
        Player online = Bukkit.getPlayer(uuid);
        if (online != null) {
            plugin.getAuth().clearOnQuit(online);
            online.resetTitle();
            online.updateCommands();
        }
        plugin.getAudit().log(AuditLogger.Severity.INFO, "DEOP",
                sender.getName() + " de-opped " + resolvedName + " (" + uuid + ")");
        plugin.getCfg().send(sender, "op.deopped", "%player%", resolvedName);
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        if (args.length == 1 && canUseDeop(sender)) {
            String prefix = args[0].toLowerCase();
            return Bukkit.getOperators().stream()
                    .map(OfflinePlayer::getName)
                    .filter(n -> n != null && n.toLowerCase().startsWith(prefix))
                    .toList();
        }
        return List.of();
    }
}
