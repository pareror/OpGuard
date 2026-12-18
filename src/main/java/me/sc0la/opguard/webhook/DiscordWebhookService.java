package me.sc0la.opguard.webhook;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.storage.AuditLogger;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;

public final class DiscordWebhookService {
    private final OpGuardPlugin plugin;
    private final HttpClient http;
    private final AtomicLong lastSentMs = new AtomicLong(0L);

    public DiscordWebhookService(OpGuardPlugin plugin) {
        this.plugin = plugin;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    public void sendAlert(String eventKey, AuditLogger.Severity severity, String title, String description) {
        var cfg = plugin.getConfig();
        if (!cfg.getBoolean("discord-webhook.enabled", false)) return;
        if (eventKey != null && !cfg.getBoolean("discord-webhook.events." + eventKey, true)) return;
        String url = cfg.getString("discord-webhook.url", "").trim();
        if (url.isEmpty() || !url.startsWith("https://")) return;

        long rateLimit = cfg.getLong("discord-webhook.rate-limit-ms", 1500L);
        long now = System.currentTimeMillis();
        long prev = lastSentMs.get();
        if (now - prev < rateLimit || !lastSentMs.compareAndSet(prev, now)) {
            return;
        }

        int color = switch (severity) {
            case CRITICAL -> 15680580;
            case WARN -> 16098851;
            case INFO -> 3718648;
        };
        String serverName = cfg.getString("discord-webhook.server-name", "Minecraft Server");
        String json = "{"
                + "\"username\":\"OpGuard Security\","
                + "\"embeds\":[{"
                + "\"title\":\"" + escapeJson(title) + "\","
                + "\"description\":\"" + escapeJson(description) + "\","
                + "\"color\":" + color + ","
                + "\"footer\":{\"text\":\"" + escapeJson(serverName + " • OpGuard v2.1 by sc0la") + "\"},"
                + "\"timestamp\":\"" + Instant.now() + "\""
                + "}]}";

        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(6))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build();

        http.sendAsync(req, HttpResponse.BodyHandlers.discarding())
                .exceptionally(ex -> {
                    plugin.getLogger().warning("Discord webhook send failed: " + ex.getMessage());
                    return null;
                });
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "");
    }
}
