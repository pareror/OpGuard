package me.sc0la.opguard.webhook;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.storage.AuditLogger;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;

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
                .connectTimeout(Duration.ofSeconds(6))
                .build();
    }

    public void sendAlert(String eventKey, AuditLogger.Severity severity, String title, String description) {
        var cfg = plugin.getConfig();
        if (!cfg.getBoolean("discord-webhook.enabled", false)) return;
        if (eventKey != null && !cfg.getBoolean("discord-webhook.events." + eventKey, true)) return;

        String url = cfg.getString("discord-webhook.url", "").trim();
        URI uri = parseWebhookUri(url);
        if (uri == null) return;

        long rateLimit = cfg.getLong("discord-webhook.rate-limit-ms", 1500L);
        long now = System.currentTimeMillis();
        long prev = lastSentMs.get();
        if (now - prev < rateLimit || !lastSentMs.compareAndSet(prev, now)) {
            return;
        }

        int color = switch (severity) {
            case CRITICAL -> 15548997; // #ED4245 Discord Red
            case WARN -> 16098851;     // #F5A623 Amber
            case INFO -> 1096065;      // #10B981 Emerald
        };

        String json = buildPayload(title, description, color);
        HttpRequest req = buildRequest(uri, json);

        http.sendAsync(req, HttpResponse.BodyHandlers.ofString())
                .thenAccept(resp -> {
                    int code = resp.statusCode();
                    if (code < 200 || code >= 300) {
                        String body = resp.body() == null ? "" : resp.body();
                        if (body.length() > 220) body = body.substring(0, 220) + "...";
                        plugin.getLogger().warning("Discord webhook returned HTTP " + code + ": " + body);
                    }
                })
                .exceptionally(ex -> {
                    plugin.getLogger().warning("Discord webhook send failed: " + ex.getMessage());
                    return null;
                });
    }

    /**
     * Diagnostic test triggered by `/opguard discord test` — bypasses rate-limit and reports the exact HTTP result.
     */
    public void sendTest(CommandSender sender) {
        var cfg = plugin.getConfig();
        String prefix = plugin.getCfg().rawMsg("prefix");
        if (!cfg.getBoolean("discord-webhook.enabled", false)) {
            sender.sendMessage(prefix + "§cDiscord webhook is disabled! Set §ediscord-webhook.enabled: true §cin §fconfig.yml §cand run §e/opguard reload§c.");
            return;
        }
        String url = cfg.getString("discord-webhook.url", "").trim();
        URI uri = parseWebhookUri(url);
        if (uri == null) {
            sender.sendMessage(prefix + "§cInvalid or empty §ediscord-webhook.url §cin §fconfig.yml§c! Must start with §fhttps://discord.com/api/webhooks/...");
            return;
        }

        sender.sendMessage(prefix + "§7Sending test alert to Discord webhook...");
        String json = buildPayload(
                "OpGuard Webhook Connected!",
                "**Status:** Real-time security alerts are working properly.\n**Triggered by:** `" + sender.getName() + "`\n**Version:** `v" + plugin.getDescription().getVersion() + "`",
                1096065 // Emerald green
        );
        HttpRequest req = buildRequest(uri, json);

        http.sendAsync(req, HttpResponse.BodyHandlers.ofString())
                .thenAccept(resp -> Bukkit.getScheduler().runTask(plugin, () -> {
                    int code = resp.statusCode();
                    if (code >= 200 && code < 300) {
                        sender.sendMessage(prefix + "§a✔ Discord webhook test succeeded (HTTP " + code + ")! Check your Discord channel.");
                    } else {
                        String body = resp.body() == null ? "" : resp.body();
                        if (body.length() > 160) body = body.substring(0, 160) + "...";
                        sender.sendMessage(prefix + "§c✖ Discord returned HTTP " + code + ": §7" + body);
                    }
                }))
                .exceptionally(ex -> {
                    Bukkit.getScheduler().runTask(plugin, () ->
                            sender.sendMessage(prefix + "§c✖ Discord connection failed: §7" + ex.getMessage()));
                    return null;
                });
    }

    private URI parseWebhookUri(String url) {
        if (url == null || url.isEmpty() || !url.startsWith("https://")) return null;
        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null || host.isBlank()) return null;
            return uri;
        } catch (IllegalArgumentException e) {
            plugin.getLogger().warning("Invalid discord-webhook.url in config.yml: " + e.getMessage());
            return null;
        }
    }

    private HttpRequest buildRequest(URI uri, String json) {
        return HttpRequest.newBuilder()
                .uri(uri)
                .timeout(Duration.ofSeconds(8))
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("User-Agent", "OpGuard-Minecraft/" + plugin.getDescription().getVersion())
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build();
    }

    private String buildPayload(String title, String description, int color) {
        String serverName = plugin.getConfig().getString("discord-webhook.server-name", "Minecraft Server");
        String safeTitle = clamp(title, 250);
        String safeDesc = clamp(description, 3900);
        String footer = clamp(serverName + " • OpGuard v" + plugin.getDescription().getVersion() + " by sc0la", 200);
        return "{"
                + "\"username\":\"OpGuard Security\","
                + "\"embeds\":[{"
                + "\"title\":\"" + escapeJson(safeTitle) + "\","
                + "\"description\":\"" + escapeJson(safeDesc) + "\","
                + "\"color\":" + color + ","
                + "\"footer\":{\"text\":\"" + escapeJson(footer) + "\"},"
                + "\"timestamp\":\"" + Instant.now() + "\""
                + "}]}";
    }

    private static String clamp(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    public static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> {}
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c >= 0x20) sb.append(c);
                }
            }
        }
        return sb.toString();
    }
}
