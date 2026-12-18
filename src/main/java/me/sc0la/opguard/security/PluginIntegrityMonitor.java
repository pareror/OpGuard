package me.sc0la.opguard.security;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.storage.AuditLogger;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.*;

/**
 * File Integrity Monitoring (FIM) for plugins/*.jar using SHA-256.
 * Detects unauthorized plugin drops, silent backdoor injections, or JAR tampering between restarts.
 */
public final class PluginIntegrityMonitor {
    private final OpGuardPlugin plugin;
    private final File baselineFile;

    public PluginIntegrityMonitor(OpGuardPlugin plugin) {
        this.plugin = plugin;
        File dataDir = new File(plugin.getDataFolder(), "data");
        if (!dataDir.exists()) dataDir.mkdirs();
        this.baselineFile = new File(dataDir, "fim_hashes.yml");
    }

    public List<String> checkAndUpdateBaseline(boolean updateBaseline) {
        File pluginsDir = plugin.getDataFolder().getParentFile();
        if (pluginsDir == null || !pluginsDir.isDirectory()) return List.of();

        Map<String, String> current = new TreeMap<>();
        File[] jars = pluginsDir.listFiles((dir, name) -> name.toLowerCase(Locale.ROOT).endsWith(".jar"));
        if (jars != null) {
            for (File jar : jars) {
                try {
                    current.put(jar.getName(), sha256(jar));
                } catch (Exception e) {
                    plugin.getLogger().warning("FIM failed to hash " + jar.getName() + ": " + e.getMessage());
                }
            }
        }

        if (!baselineFile.exists()) {
            saveBaseline(current);
            plugin.getAudit().log(AuditLogger.Severity.INFO, "FIM_BASELINE",
                    "Created initial SHA-256 baseline for " + current.size() + " plugin JARs.");
            return List.of();
        }

        YamlConfiguration yml = new YamlConfiguration();
        yml.options().pathSeparator('/');
        try {
            yml.load(baselineFile);
        } catch (Exception e) {
            plugin.getLogger().warning("Could not load fim_hashes.yml: " + e.getMessage());
        }
        var sec = yml.getConfigurationSection("jars");
        Map<String, String> previous = new TreeMap<>();
        if (sec != null) {
            for (String k : sec.getKeys(false)) previous.put(k, sec.getString(k, ""));
        }

        List<String> changes = new ArrayList<>();
        for (var e : current.entrySet()) {
            String prevHash = previous.get(e.getKey());
            if (prevHash == null) {
                changes.add("ADDED: " + e.getKey());
            } else if (!prevHash.equalsIgnoreCase(e.getValue())) {
                changes.add("MODIFIED: " + e.getKey());
            }
        }
        for (String oldName : previous.keySet()) {
            if (!current.containsKey(oldName)) {
                changes.add("REMOVED: " + oldName);
            }
        }

        if (!changes.isEmpty()) {
            String summary = String.join(", ", changes);
            plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "FIM_TAMPER",
                    "Plugin JAR integrity changes detected: " + summary);
            plugin.getWebhook().sendAlert("fim-tamper", AuditLogger.Severity.CRITICAL,
                    "FIM ALERT: Plugin JAR Changes Detected!",
                    "The following changes were detected in `plugins/`:\n```\n" + String.join("\n", changes) + "\n```\nRun `/opguard fim accept` from console if this update was intentional.");
        }
        if (updateBaseline) {
            saveBaseline(current);
        }
        return changes;
    }

    private void saveBaseline(Map<String, String> hashes) {
        YamlConfiguration yml = new YamlConfiguration();
        yml.options().pathSeparator('/');
        for (var e : hashes.entrySet()) {
            yml.set("jars/" + e.getKey(), e.getValue());
        }
        try {
            File tmp = new File(baselineFile.getParentFile(), baselineFile.getName() + ".tmp");
            yml.save(tmp);
            Files.move(tmp.toPath(), baselineFile.toPath(),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            try {
                File tmp = new File(baselineFile.getParentFile(), baselineFile.getName() + ".tmp");
                Files.move(tmp.toPath(), baselineFile.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            } catch (Exception ex) {
                plugin.getLogger().warning("Could not save fim_hashes.yml: " + ex.getMessage());
            }
        } catch (Exception e) {
            plugin.getLogger().warning("Could not save fim_hashes.yml: " + e.getMessage());
        }
    }

    private static String sha256(File file) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(file.toPath())) {
            byte[] buf = new byte[8192];
            int r;
            while ((r = in.read(buf)) != -1) md.update(buf, 0, r);
        }
        StringBuilder sb = new StringBuilder(64);
        for (byte b : md.digest()) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
