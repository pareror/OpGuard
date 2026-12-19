package me.sc0la.opguard.security;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.storage.AuditLogger;
import org.bukkit.Bukkit;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.plugin.Plugin;

import java.io.File;
import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * File Integrity Monitoring (FIM) for plugins/*.jar using SHA-256.
 * Tracks per-file pending changes (ADDED / MODIFIED / REMOVED) so verified admins
 * can interactively Accept or Reject individual plugin updates via clickable chat or console.
 */
public final class PluginIntegrityMonitor {
    public enum ChangeType { ADDED, MODIFIED, REMOVED }

    public record FimChange(ChangeType type, String fileName, String oldHash, String newHash) {
        public String shortOld() {
            return oldHash == null || oldHash.length() < 10 ? "none" : oldHash.substring(0, 10);
        }
        public String shortNew() {
            return newHash == null || newHash.length() < 10 ? "none" : newHash.substring(0, 10);
        }
        public String summaryLine() {
            return switch (type) {
                case ADDED -> "ADDED: " + fileName + " (" + shortNew() + ")";
                case MODIFIED -> "MODIFIED: " + fileName + " (" + shortOld() + " -> " + shortNew() + ")";
                case REMOVED -> "REMOVED: " + fileName;
            };
        }
    }

    private final OpGuardPlugin plugin;
    private final File baselineFile;
    private final File quarantineDir;
    private final List<FimChange> pendingChanges = new CopyOnWriteArrayList<>();

    public PluginIntegrityMonitor(OpGuardPlugin plugin) {
        this.plugin = plugin;
        File dataDir = new File(plugin.getDataFolder(), "data");
        if (!dataDir.exists()) dataDir.mkdirs();
        this.baselineFile = new File(dataDir, "fim_hashes.yml");
        this.quarantineDir = new File(plugin.getDataFolder(), "quarantine");
    }

    public List<FimChange> getPendingChanges() {
        return List.copyOf(pendingChanges);
    }

    public boolean hasPendingChanges() {
        return !pendingChanges.isEmpty();
    }

    public List<FimChange> scan(boolean sendAlert) {
        File pluginsDir = plugin.getDataFolder().getParentFile();
        if (pluginsDir == null || !pluginsDir.isDirectory()) return List.of();

        Map<String, String> current = scanCurrentJars(pluginsDir);

        if (!baselineFile.exists()) {
            saveBaseline(current);
            pendingChanges.clear();
            plugin.getAudit().log(AuditLogger.Severity.INFO, "FIM_BASELINE",
                    "Created initial SHA-256 baseline for " + current.size() + " plugin JARs.");
            return List.of();
        }

        Map<String, String> previous = loadBaseline();
        List<FimChange> changes = new ArrayList<>();

        for (var e : current.entrySet()) {
            String prevHash = previous.get(e.getKey());
            if (prevHash == null) {
                changes.add(new FimChange(ChangeType.ADDED, e.getKey(), null, e.getValue()));
            } else if (!prevHash.equalsIgnoreCase(e.getValue())) {
                changes.add(new FimChange(ChangeType.MODIFIED, e.getKey(), prevHash, e.getValue()));
            }
        }
        for (var oldEntry : previous.entrySet()) {
            if (!current.containsKey(oldEntry.getKey())) {
                changes.add(new FimChange(ChangeType.REMOVED, oldEntry.getKey(), oldEntry.getValue(), null));
            }
        }

        pendingChanges.clear();
        pendingChanges.addAll(changes);

        if (!changes.isEmpty() && sendAlert) {
            StringBuilder sb = new StringBuilder();
            for (FimChange c : changes) {
                sb.append("• ").append(c.summaryLine()).append("\n");
            }
            plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "FIM_TAMPER",
                    "Plugin JAR integrity changes detected (" + changes.size() + "): "
                            + String.join(", ", changes.stream().map(FimChange::summaryLine).toList()));
            plugin.getWebhook().sendAlert("fim-tamper", AuditLogger.Severity.CRITICAL,
                    "FIM ALERT: " + changes.size() + " Plugin JAR Change(s) Detected!",
                    "The following plugin fingerprint changes require confirmation:\n```\n"
                            + sb.toString().trim()
                            + "\n```\n**Actions (In-Game or Console):**\n"
                            + "• Interactive review: `/opguard fim review`\n"
                            + "• Accept one: `/opguard fim accept <file.jar>`\n"
                            + "• Reject/Disable: `/opguard fim reject <file.jar>`\n"
                            + "• Accept all: `/opguard fim accept all`");
        }
        return changes;
    }

    /**
     * Accept a single plugin's new SHA-256 fingerprint (or confirm its removal) and update fim_hashes.yml.
     */
    public boolean acceptFile(String fileName, String actor) {
        if (fileName == null || fileName.isBlank()) return false;
        FimChange match = findPending(fileName);
        if (match == null) {
            scan(false);
            match = findPending(fileName);
            if (match == null) return false;
        }

        Map<String, String> baseline = loadBaseline();
        if (match.type() == ChangeType.REMOVED) {
            baseline.remove(match.fileName());
        } else {
            File pluginsDir = plugin.getDataFolder().getParentFile();
            File jar = new File(pluginsDir, match.fileName());
            if (!jar.exists()) {
                baseline.remove(match.fileName());
            } else {
                try {
                    baseline.put(match.fileName(), sha256(jar));
                } catch (Exception e) {
                    plugin.getLogger().warning("FIM accept failed to hash " + match.fileName() + ": " + e.getMessage());
                    return false;
                }
            }
        }
        saveBaseline(baseline);
        pendingChanges.remove(match);

        plugin.getAudit().log(AuditLogger.Severity.INFO, "FIM_ACCEPTED",
                actor + " accepted FIM fingerprint change: " + match.summaryLine());
        plugin.getWebhook().sendAlert("fim-tamper", AuditLogger.Severity.INFO,
                "FIM Fingerprint Accepted",
                "**Reviewed by:** `" + actor + "`\n**Accepted:** `" + match.summaryLine() + "`\nRemaining pending changes: `" + pendingChanges.size() + "`");
        return true;
    }

    /**
     * Accept all currently detected plugin JAR changes and refresh fim_hashes.yml.
     */
    public int acceptAll(String actor) {
        File pluginsDir = plugin.getDataFolder().getParentFile();
        if (pluginsDir == null || !pluginsDir.isDirectory()) return 0;
        if (pendingChanges.isEmpty()) scan(false);
        int count = pendingChanges.size();
        Map<String, String> current = scanCurrentJars(pluginsDir);
        saveBaseline(current);
        pendingChanges.clear();

        plugin.getAudit().log(AuditLogger.Severity.INFO, "FIM_ACCEPTED_ALL",
                actor + " accepted all FIM baseline changes (" + count + " changes, " + current.size() + " JARs hashed).");
        plugin.getWebhook().sendAlert("fim-tamper", AuditLogger.Severity.INFO,
                "FIM Baseline Updated (All Accepted)",
                "**Reviewed by:** `" + actor + "`\nAccepted `" + count + "` change(s). Baseline now tracks `" + current.size() + "` plugin JARs.");
        return count;
    }

    /**
     * Reject an unapproved ADDED/MODIFIED plugin JAR: disables it live if loaded and attempts to quarantine the file.
     * Returns a human-readable status message.
     */
    public String rejectFile(String fileName, String actor) {
        if (fileName == null || fileName.isBlank()) return "Invalid file name.";
        FimChange match = findPending(fileName);
        if (match == null) {
            scan(false);
            match = findPending(fileName);
            if (match == null) return null;
        }

        if (match.type() == ChangeType.REMOVED) {
            plugin.getAudit().log(AuditLogger.Severity.WARN, "FIM_REJECTED",
                    actor + " rejected removal of " + match.fileName() + " (kept original hash in baseline).");
            plugin.getWebhook().sendAlert("fim-tamper", AuditLogger.Severity.WARN,
                    "FIM Removal Rejected",
                    "**Reviewed by:** `" + actor + "`\n**File:** `" + match.fileName() + "`\nOriginal SHA-256 kept in baseline — restore the missing JAR.");
            return "Kept original hash in baseline — restore " + match.fileName() + " to plugins/.";
        }

        // Prevent accidentally disabling OpGuard itself via reject
        if (isSelfJar(match.fileName())) {
            return "Cannot quarantine OpGuard itself while running! Replace the JAR manually while stopped.";
        }

        boolean disabledPlugin = false;
        String disabledName = null;
        for (Plugin loaded : Bukkit.getPluginManager().getPlugins()) {
            File jarFile = getPluginJarFile(loaded);
            if (jarFile != null && jarFile.getName().equalsIgnoreCase(match.fileName())) {
                if (loaded.isEnabled()) {
                    Bukkit.getPluginManager().disablePlugin(loaded);
                    disabledPlugin = true;
                    disabledName = loaded.getName();
                }
                break;
            }
        }

        boolean moved = false;
        File pluginsDir = plugin.getDataFolder().getParentFile();
        File src = new File(pluginsDir, match.fileName());
        if (src.exists()) {
            if (!quarantineDir.exists()) quarantineDir.mkdirs();
            File dest = new File(quarantineDir, match.fileName() + ".quarantined");
            try {
                Files.move(src.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
                moved = true;
                pendingChanges.remove(match);
            } catch (Exception ignored) {
                // On Windows, a loaded JAR file handle stays locked until JVM shutdown
            }
        }

        String details;
        if (moved) {
            details = (disabledPlugin ? "Disabled plugin '" + disabledName + "' & " : "")
                    + "Moved " + match.fileName() + " to plugins/OpGuard/quarantine/!";
        } else if (disabledPlugin) {
            details = "Disabled plugin '" + disabledName + "' live! File is locked by OS — delete plugins/" + match.fileName() + " after stopping the server.";
        } else {
            details = "Could not move plugins/" + match.fileName() + " (file locked by OS). Stop the server and remove it manually!";
        }

        plugin.getAudit().log(AuditLogger.Severity.CRITICAL, "FIM_REJECTED",
                actor + " rejected FIM change for " + match.fileName() + " -> " + details);
        plugin.getWebhook().sendAlert("fim-tamper", AuditLogger.Severity.CRITICAL,
                "FIM Change REJECTED (Quarantine Action)",
                "**Reviewed by:** `" + actor + "`\n**File:** `" + match.fileName() + "`\n**Result:** " + details);
        return details;
    }

    private FimChange findPending(String fileName) {
        for (FimChange c : pendingChanges) {
            if (c.fileName().equalsIgnoreCase(fileName)) return c;
        }
        return null;
    }

    private boolean isSelfJar(String fileName) {
        File self = getPluginJarFile(plugin);
        return self != null && self.getName().equalsIgnoreCase(fileName);
    }

    private static File getPluginJarFile(Plugin p) {
        try {
            CodeSource cs = p.getClass().getProtectionDomain().getCodeSource();
            if (cs == null) return null;
            URL loc = cs.getLocation();
            return loc == null ? null : new File(loc.toURI());
        } catch (Exception e) {
            return null;
        }
    }

    private Map<String, String> scanCurrentJars(File pluginsDir) {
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
        return current;
    }

    private Map<String, String> loadBaseline() {
        Map<String, String> map = new TreeMap<>();
        if (!baselineFile.exists()) return map;
        YamlConfiguration yml = new YamlConfiguration();
        yml.options().pathSeparator('/');
        try {
            yml.load(baselineFile);
        } catch (Exception e) {
            plugin.getLogger().warning("Could not load fim_hashes.yml: " + e.getMessage());
        }
        var sec = yml.getConfigurationSection("jars");
        if (sec != null) {
            for (String k : sec.getKeys(false)) map.put(k, sec.getString(k, ""));
        }
        return map;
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
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            try {
                File tmp = new File(baselineFile.getParentFile(), baselineFile.getName() + ".tmp");
                Files.move(tmp.toPath(), baselineFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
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
