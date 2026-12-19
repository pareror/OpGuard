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

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

public final class TempOpCommand implements TabExecutor {
    private final OpGuardPlugin plugin;

    public TempOpCommand(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    private boolean canUseTempOp(CommandSender sender) {
        if (sender instanceof ConsoleCommandSender) return true;
        if (sender instanceof Player p) {
            if (plugin.getAuth().isQuarantined(p.getUniqueId())) return false;
            return plugin.getSecurity().canUsePrivileged(p) || p.hasPermission("opguard.tempop");
        }
        return sender.hasPermission("opguard.tempop");
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (!canUseTempOp(sender)) {
            plugin.getCfg().send(sender, "no-permission");
            return true;
        }
        if (args.length < 2) {
            plugin.getCfg().send(sender, "invalid-usage", "%usage%", "/tempop <player> <duration> [reason]");
            return true;
        }

        UUID uuid = CompatUtil.resolveKnownUuid(args[0], plugin.getStore());
        if (uuid == null) {
            plugin.getCfg().send(sender, "player-not-found", "%player%", args[0]);
            return true;
        }
        long durationMs = parseDurationMs(args[1]);
        if (durationMs <= 0) {
            plugin.getCfg().send(sender, "tempop.invalid-duration");
            return true;
        }

        String reason = args.length >= 3
                ? String.join(" ", Arrays.copyOfRange(args, 2, args.length))
                : "Maintenance";

        OfflinePlayer ofp = Bukkit.getOfflinePlayer(uuid);
        String name = ofp.getName() != null ? ofp.getName() : args[0];

        plugin.getStore().grantTempOp(uuid, name, durationMs, reason, sender.getName());
        ofp.setOp(true);

        plugin.getCfg().send(sender, "tempop.granted",
                "%player%", name, "%duration%", args[1], "%reason%", reason);
        Player online = Bukkit.getPlayer(uuid);
        if (online != null) {
            plugin.getCfg().send(online, "tempop.target-granted",
                    "%duration%", args[1], "%reason%", reason);
        }

        plugin.getAudit().log(AuditLogger.Severity.INFO, "TEMPOP_GRANTED",
                sender.getName() + " granted TempOP to " + name + " for " + args[1] + " (Reason: " + reason + ")");
        plugin.getWebhook().sendAlert("tempop", AuditLogger.Severity.INFO,
                "Temporary OP Granted",
                "**Player:** `" + name + "`\n**By:** `" + sender.getName() + "`\n**Duration:** `" + args[1] + "`\n**Reason:** " + reason);
        return true;
    }

    public static long parseDurationMs(String raw) {
        if (raw == null) return -1;
        String s = raw.trim().toLowerCase(Locale.ROOT);
        if (s.length() < 2) return -1;
        char unit = s.charAt(s.length() - 1);
        long value;
        try {
            value = Long.parseLong(s.substring(0, s.length() - 1));
        } catch (NumberFormatException ex) {
            return -1;
        }
        if (value <= 0) return -1;
        return switch (unit) {
            case 's' -> value * 1000L;
            case 'm' -> value * 60_000L;
            case 'h' -> value * 3_600_000L;
            case 'd' -> value * 86_400_000L;
            default -> -1;
        };
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        if (!canUseTempOp(sender)) return List.of();
        if (args.length == 1) {
            String pref = args[0].toLowerCase(Locale.ROOT);
            return Bukkit.getOnlinePlayers().stream().map(Player::getName)
                    .filter(n -> n.toLowerCase(Locale.ROOT).startsWith(pref)).toList();
        }
        if (args.length == 2) return List.of("10m", "30m", "1h", "6h", "1d");
        return List.of();
    }
}
