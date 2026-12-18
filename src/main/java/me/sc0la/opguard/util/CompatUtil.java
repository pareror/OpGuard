package me.sc0la.opguard.util;

import me.sc0la.opguard.storage.OperatorStore;
import net.md_5.bungee.api.ChatMessageType;
import net.md_5.bungee.api.chat.TextComponent;
import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.OfflinePlayer;
import org.bukkit.entity.Player;

import java.util.*;

/**
 * Pure Spigot + Paper universal compatibility helpers (Zero Paper-only calls, Zero NMS).
 */
public final class CompatUtil {
    private CompatUtil() {}

    public static String color(String s) {
        return s == null ? "" : ChatColor.translateAlternateColorCodes('&', s);
    }

    public static void sendActionBar(Player p, String legacyText) {
        if (p == null || !p.isOnline()) return;
        p.spigot().sendMessage(ChatMessageType.ACTION_BAR, TextComponent.fromLegacyText(legacyText));
    }

    /**
     * Resolves a player's UUID without any blocking Mojang HTTP call and without Paper-only methods.
     */
    public static UUID resolveKnownUuid(String playerName, OperatorStore store) {
        if (playerName == null || playerName.isBlank()) return null;
        Player online = Bukkit.getPlayerExact(playerName);
        if (online != null) return online.getUniqueId();

        if (store != null) {
            var existing = store.findByName(playerName);
            if (existing != null) return existing.uuid;
        }

        // Check existing operators first (fast)
        for (OfflinePlayer op : Bukkit.getOperators()) {
            if (op.getName() != null && op.getName().equalsIgnoreCase(playerName)) {
                return op.getUniqueId();
            }
        }
        // Fallback: locally known offline players (pure Spigot + Paper compatible, never blocks on Mojang API)
        for (OfflinePlayer ofp : Bukkit.getOfflinePlayers()) {
            if (ofp.getName() != null && ofp.getName().equalsIgnoreCase(playerName)) {
                return ofp.getUniqueId();
            }
        }
        return null;
    }

    public static String normalizeBaseCommand(String input) {
        if (input == null) return "";
        String s = input.trim().toLowerCase(Locale.ROOT);
        while (s.startsWith("/")) s = s.substring(1).trim();
        int space = s.indexOf(' ');
        if (space >= 0) s = s.substring(0, space);
        int colon = s.indexOf(':');
        if (colon >= 0 && colon + 1 < s.length()) s = s.substring(colon + 1);
        return s.trim();
    }

    /**
     * Extracts the primary command AND any subcommands invoked via `/execute ... run <cmd>` (including nested).
     */
    public static List<String> extractAllBaseCommands(String rawInput) {
        if (rawInput == null || rawInput.isBlank()) return List.of();
        List<String> out = new ArrayList<>(2);
        String trimmed = rawInput.trim();
        while (trimmed.startsWith("/")) trimmed = trimmed.substring(1).trim();
        if (trimmed.isEmpty()) return List.of();

        String[] tokens = trimmed.split("\\s+");
        String first = normalizeBaseCommand(tokens[0]);
        if (!first.isEmpty()) out.add(first);

        // Scan for `execute ... run <subcommand>` chains
        if (first.equals("execute")) {
            for (int i = 1; i < tokens.length - 1; i++) {
                if (tokens[i].equalsIgnoreCase("run")) {
                    String sub = normalizeBaseCommand(tokens[i + 1]);
                    if (!sub.isEmpty()) out.add(sub);
                }
            }
        }
        return out;
    }
}
