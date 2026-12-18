package me.sc0la.opguard.storage;

import me.sc0la.opguard.OpGuardPlugin;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

public final class AuditLogger {
    public enum Severity { INFO, WARN, CRITICAL }

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final int MAX_RECENT = 100;

    private final OpGuardPlugin plugin;
    private final Path logsDir;
    private final Deque<String> recent = new ArrayDeque<>(MAX_RECENT);

    public AuditLogger(OpGuardPlugin plugin) {
        this.plugin = plugin;
        this.logsDir = plugin.getDataFolder().toPath().resolve("logs");
        try {
            Files.createDirectories(logsDir);
        } catch (IOException ignored) {
        }
    }

    public synchronized void log(Severity severity, String category, String message) {
        if (!plugin.getConfig().getBoolean("audit-log.enabled", true)) return;
        String line = "[" + LocalDateTime.now().format(TS_FMT) + "] [" + severity + "] [" + category + "] " + message;
        if (recent.size() >= MAX_RECENT) recent.removeFirst();
        recent.addLast(line);

        if (plugin.getConfig().getBoolean("audit-log.console-mirror", true)) {
            if (severity == Severity.CRITICAL) plugin.getLogger().severe("[AUDIT] " + category + ": " + message);
            else if (severity == Severity.WARN) plugin.getLogger().warning("[AUDIT] " + category + ": " + message);
            else plugin.getLogger().info("[AUDIT] " + category + ": " + message);
        }

        Path dayFile = logsDir.resolve("audit-" + LocalDate.now() + ".log");
        try {
            Files.writeString(dayFile, line + System.lineSeparator(), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            plugin.getLogger().warning("Could not write audit log: " + e.getMessage());
        }
    }

    public synchronized List<String> getRecent(int count) {
        List<String> all = new ArrayList<>(recent);
        int from = Math.max(0, all.size() - Math.max(1, count));
        return all.subList(from, all.size());
    }
}
