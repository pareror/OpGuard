package me.sc0la.opguard.config;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.util.CompatUtil;
import org.bukkit.Material;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class ConfigManager {
    private final OpGuardPlugin plugin;
    private FileConfiguration messages;

    private Set<String> blockedCommands = Set.of();
    private Set<Material> restrictedMaterials = Set.of();
    private Set<String> monitoredPermissions = Set.of();
    private List<String> bannedWords = List.of();

    public ConfigManager(OpGuardPlugin plugin) {
        this.plugin = plugin;
        reload();
    }

    public void reload() {
        plugin.saveDefaultConfig();
        plugin.reloadConfig();
        ensureLocaleFile("messages.yml");
        ensureLocaleFile("messages_it.yml");

        String lang = plugin.getConfig().getString("language", "en").toLowerCase(Locale.ROOT);
        String fileName = lang.equals("it") ? "messages_it.yml" : "messages.yml";
        File msgFile = new File(plugin.getDataFolder(), fileName);
        this.messages = YamlConfiguration.loadConfiguration(msgFile);
        var defaultStream = plugin.getResource(fileName);
        if (defaultStream != null) {
            this.messages.setDefaults(YamlConfiguration.loadConfiguration(
                    new InputStreamReader(defaultStream, StandardCharsets.UTF_8)));
        }

        Set<String> cmds = new HashSet<>();
        for (String raw : plugin.getConfig().getStringList("command-guard.blocked-commands")) {
            String norm = CompatUtil.normalizeBaseCommand(raw);
            if (!norm.isEmpty()) cmds.add(norm);
        }
        this.blockedCommands = Collections.unmodifiableSet(cmds);

        Set<Material> mats = EnumSet.noneOf(Material.class);
        for (String mName : plugin.getConfig().getStringList("item-guard.restricted-materials")) {
            Material m = Material.matchMaterial(mName.trim());
            if (m != null) mats.add(m);
        }
        this.restrictedMaterials = Collections.unmodifiableSet(mats);

        Set<String> perms = new HashSet<>();
        for (String p : plugin.getConfig().getStringList("security.wildcard-guard.monitored-permissions")) {
            if (p != null && !p.isBlank()) perms.add(p.trim());
        }
        this.monitoredPermissions = Collections.unmodifiableSet(perms);

        List<String> words = new ArrayList<>();
        for (String w : plugin.getConfig().getStringList("chat-filter.banned-words")) {
            if (w != null && !w.isBlank()) words.add(w.trim().toLowerCase(Locale.ROOT));
        }
        this.bannedWords = Collections.unmodifiableList(words);
    }

    private void ensureLocaleFile(String name) {
        File f = new File(plugin.getDataFolder(), name);
        if (!f.exists()) plugin.saveResource(name, false);
    }

    public String rawMsg(String key, String... replacements) {
        String s = messages.getString(key, "&c[Missing message: " + key + "]");
        for (int i = 0; i + 1 < replacements.length; i += 2) {
            s = s.replace(replacements[i], replacements[i + 1] == null ? "" : replacements[i + 1]);
        }
        return CompatUtil.color(s);
    }

    public String prefixed(String key, String... replacements) {
        return rawMsg("prefix") + rawMsg(key, replacements);
    }

    public void send(CommandSender sender, String key, String... replacements) {
        sender.sendMessage(prefixed(key, replacements));
    }

    public FileConfiguration cfg() { return plugin.getConfig(); }
    public Set<String> getBlockedCommands() { return blockedCommands; }
    public Set<Material> getRestrictedMaterials() { return restrictedMaterials; }
    public Set<String> getMonitoredPermissions() { return monitoredPermissions; }
    public List<String> getBannedWords() { return bannedWords; }

    public void addBlockedCommand(String cmd) {
        String norm = CompatUtil.normalizeBaseCommand(cmd);
        if (norm.isEmpty()) return;
        List<String> list = new ArrayList<>(cfg().getStringList("command-guard.blocked-commands"));
        if (list.stream().noneMatch(s -> CompatUtil.normalizeBaseCommand(s).equals(norm))) {
            list.add(norm);
            cfg().set("command-guard.blocked-commands", list);
            plugin.saveConfig();
            reload();
        }
    }

    public boolean removeBlockedCommand(String cmd) {
        String norm = CompatUtil.normalizeBaseCommand(cmd);
        List<String> list = new ArrayList<>(cfg().getStringList("command-guard.blocked-commands"));
        boolean removed = list.removeIf(s -> CompatUtil.normalizeBaseCommand(s).equals(norm));
        if (removed) {
            cfg().set("command-guard.blocked-commands", list);
            plugin.saveConfig();
            reload();
        }
        return removed;
    }
}
