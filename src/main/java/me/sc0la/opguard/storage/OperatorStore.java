package me.sc0la.opguard.storage;

import me.sc0la.opguard.OpGuardPlugin;
import org.bukkit.Bukkit;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public final class OperatorStore {
    private final OpGuardPlugin plugin;
    private final File file;
    private final Map<UUID, OperatorRecord> records = new ConcurrentHashMap<>();

    public static final class OperatorRecord {
        public final UUID uuid;
        public String name;
        public boolean whitelisted;
        public String addedBy;
        public long addedAt;

        // Auth credentials (NEVER plaintext PINs or backup codes!)
        public String pinSalt = "";
        public String pinHash = "";
        public String totpSecret = "";
        public boolean totpEnabled = false;
        public long lastTotpStep = -1L; // Anti-replay!
        public String pendingTotpSecret = "";
        public boolean pendingTotpReplacesPin = false;
        public String pendingPinRaw = "";
        public long pendingPinExpiresAt = 0L;
        public List<String> backupCodeHashes = new ArrayList<>();

        // IP-bound trusted session + Zero-Privilege Quarantine recovery
        public String trustedIp = "";
        public long sessionExpiresAt = 0L;
        public boolean suspendedOp = false;

        // Persistent brute-force lockout across disconnects/rejoins (with automatic decay!)
        public int failedAttempts = 0;
        public long lastFailedAttemptMs = 0L;
        public long lockoutUntilMs = 0L;

        // Temporary OP
        public long tempOpExpiresAt = 0L;
        public String tempOpReason = "";

        public OperatorRecord(UUID uuid, String name) {
            this.uuid = uuid;
            this.name = name;
        }

        public boolean hasPin() {
            return pinHash != null && !pinHash.isEmpty() && pinSalt != null && !pinSalt.isEmpty();
        }

        public boolean hasTotp() {
            return totpEnabled && totpSecret != null && !totpSecret.isEmpty();
        }

        public boolean hasConfiguredForMode(String mode) {
            if (mode == null) return hasPin() || hasTotp();
            return switch (mode.toUpperCase(Locale.ROOT)) {
                case "PIN" -> hasPin();
                case "TOTP" -> hasTotp();
                default -> hasPin() || hasTotp();
            };
        }

        public boolean hasActiveTempOp() {
            return tempOpExpiresAt > System.currentTimeMillis();
        }
    }

    public OperatorStore(OpGuardPlugin plugin) {
        this.plugin = plugin;
        File dir = new File(plugin.getDataFolder(), "data");
        if (!dir.exists()) dir.mkdirs();
        this.file = new File(dir, "operators.yml");
        load();
    }

    public OperatorRecord get(UUID uuid) {
        return records.get(uuid);
    }

    public OperatorRecord getOrCreate(UUID uuid, String name) {
        return records.computeIfAbsent(uuid, id -> {
            OperatorRecord r = new OperatorRecord(id, name == null ? id.toString() : name);
            r.addedAt = System.currentTimeMillis();
            return r;
        });
    }

    public OperatorRecord findByName(String name) {
        if (name == null) return null;
        for (OperatorRecord r : records.values()) {
            if (r.name != null && r.name.equalsIgnoreCase(name)) return r;
        }
        return null;
    }

    public boolean isWhitelisted(UUID uuid) {
        OperatorRecord r = records.get(uuid);
        return r != null && r.whitelisted;
    }

    public boolean isAllowedOp(UUID uuid) {
        OperatorRecord r = records.get(uuid);
        return r != null && (r.whitelisted || r.hasActiveTempOp());
    }

    public void addWhitelisted(UUID uuid, String name, String actor) {
        OperatorRecord r = getOrCreate(uuid, name);
        if (name != null && !name.isEmpty()) r.name = name;
        r.whitelisted = true;
        r.addedBy = actor;
        r.addedAt = System.currentTimeMillis();
        saveAsync();
    }

    public boolean removeWhitelisted(UUID uuid) {
        OperatorRecord r = records.get(uuid);
        if (r == null || !r.whitelisted) return false;
        r.whitelisted = false;
        r.suspendedOp = false;
        saveAsync();
        return true;
    }

    public void clearWhitelist() {
        for (OperatorRecord r : records.values()) {
            r.whitelisted = false;
            r.suspendedOp = false;
        }
        saveAsync();
    }

    public void grantTempOp(UUID uuid, String name, long durationMs, String reason, String actor) {
        OperatorRecord r = getOrCreate(uuid, name);
        if (name != null && !name.isEmpty()) r.name = name;
        r.tempOpExpiresAt = System.currentTimeMillis() + durationMs;
        r.tempOpReason = reason == null ? "" : reason;
        r.addedBy = actor;
        saveAsync();
    }

    public Collection<OperatorRecord> all() {
        return Collections.unmodifiableCollection(records.values());
    }

    public List<OperatorRecord> whitelisted() {
        return records.values().stream().filter(r -> r.whitelisted).toList();
    }

    public List<OperatorRecord> activeTempOps() {
        return records.values().stream().filter(OperatorRecord::hasActiveTempOp).toList();
    }

    public synchronized void load() {
        records.clear();
        if (!file.exists()) return;
        YamlConfiguration yml = YamlConfiguration.loadConfiguration(file);
        ConfigurationSection sec = yml.getConfigurationSection("operators");
        if (sec == null) return;
        for (String key : sec.getKeys(false)) {
            try {
                UUID uuid = UUID.fromString(key);
                ConfigurationSection s = sec.getConfigurationSection(key);
                if (s == null) continue;
                OperatorRecord r = new OperatorRecord(uuid, s.getString("name", key));
                r.whitelisted = s.getBoolean("whitelisted", false);
                r.addedBy = s.getString("addedBy", "Console");
                r.addedAt = s.getLong("addedAt", 0L);
                r.pinSalt = s.getString("pinSalt", "");
                r.pinHash = s.getString("pinHash", "");
                r.totpSecret = s.getString("totpSecret", "");
                r.totpEnabled = s.getBoolean("totpEnabled", false);
                r.lastTotpStep = s.getLong("lastTotpStep", -1L);
                r.backupCodeHashes = new ArrayList<>(s.getStringList("backupCodeHashes"));
                r.trustedIp = s.getString("trustedIp", "");
                r.sessionExpiresAt = s.getLong("sessionExpiresAt", 0L);
                r.suspendedOp = s.getBoolean("suspendedOp", false);
                r.failedAttempts = s.getInt("failedAttempts", 0);
                r.lastFailedAttemptMs = s.getLong("lastFailedAttemptMs", 0L);
                r.lockoutUntilMs = s.getLong("lockoutUntilMs", 0L);
                r.tempOpExpiresAt = s.getLong("tempOpExpiresAt", 0L);
                r.tempOpReason = s.getString("tempOpReason", "");
                records.put(uuid, r);
            } catch (IllegalArgumentException ignored) {
            }
        }
    }

    public void saveAsync() {
        if (!plugin.isEnabled()) {
            saveSync();
            return;
        }
        String snapshot = serializeToYamlString();
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> writeAtomically(snapshot));
    }

    public synchronized void saveSync() {
        writeAtomically(serializeToYamlString());
    }

    private synchronized String serializeToYamlString() {
        YamlConfiguration yml = new YamlConfiguration();
        for (OperatorRecord r : records.values()) {
            String p = "operators." + r.uuid + ".";
            yml.set(p + "name", r.name);
            yml.set(p + "whitelisted", r.whitelisted);
            yml.set(p + "addedBy", r.addedBy);
            yml.set(p + "addedAt", r.addedAt);
            yml.set(p + "pinSalt", r.pinSalt);
            yml.set(p + "pinHash", r.pinHash);
            yml.set(p + "totpSecret", r.totpSecret);
            yml.set(p + "totpEnabled", r.totpEnabled);
            yml.set(p + "lastTotpStep", r.lastTotpStep);
            yml.set(p + "backupCodeHashes", new ArrayList<>(r.backupCodeHashes));
            yml.set(p + "trustedIp", r.trustedIp);
            yml.set(p + "sessionExpiresAt", r.sessionExpiresAt);
            yml.set(p + "suspendedOp", r.suspendedOp);
            yml.set(p + "failedAttempts", r.failedAttempts);
            yml.set(p + "lastFailedAttemptMs", r.lastFailedAttemptMs);
            yml.set(p + "lockoutUntilMs", r.lockoutUntilMs);
            yml.set(p + "tempOpExpiresAt", r.tempOpExpiresAt);
            yml.set(p + "tempOpReason", r.tempOpReason);
        }
        return yml.saveToString();
    }

    private synchronized void writeAtomically(String yamlContent) {
        try {
            File tmp = new File(file.getParentFile(), "operators.yml.tmp");
            Files.writeString(tmp.toPath(), yamlContent);
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            plugin.getLogger().severe("Failed atomic save of operators.yml: " + e.getMessage());
        }
    }
}
