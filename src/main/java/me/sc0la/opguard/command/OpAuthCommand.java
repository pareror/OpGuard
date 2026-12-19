package me.sc0la.opguard.command;

import me.sc0la.opguard.OpGuardPlugin;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.entity.Player;

import java.util.List;

public final class OpAuthCommand implements TabExecutor {
    private final OpGuardPlugin plugin;

    public OpAuthCommand(OpGuardPlugin plugin) {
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
        if (args.length < 1) {
            plugin.getCfg().send(p, "invalid-usage", "%usage%", "/opauth <pin|2fa-code|backup-code>");
            return true;
        }
        plugin.getAuth().attemptAuthenticateAsync(p, args[0]);
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        return List.of();
    }
}
