package me.sc0la.opguard.command;

import me.sc0la.opguard.OpGuardPlugin;
import me.sc0la.opguard.security.PluginIntegrityMonitor;
import me.sc0la.opguard.storage.AuditLogger;
import me.sc0la.opguard.storage.OperatorStore;
import me.sc0la.opguard.util.CompatUtil;
import net.md_5.bungee.api.chat.ClickEvent;
import net.md_5.bungee.api.chat.ComponentBuilder;
import net.md_5.bungee.api.chat.HoverEvent;
import net.md_5.bungee.api.chat.TextComponent;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.entity.Player;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

public final class OpGuardCommand implements TabExecutor {
    private final OpGuardPlugin plugin;

    public OpGuardCommand(OpGuardPlugin plugin) {
        this.plugin = plugin;
    }

    private boolean hasAdminAccess(CommandSender sender) {
        if (sender instanceof ConsoleCommandSender) return true;
        if (sender instanceof Player p) {
            if (plugin.getAuth().isQuarantined(p.getUniqueId())) return false;
            return plugin.getSecurity().canUsePrivileged(p) || p.hasPermission("opguard.admin");
        }
        return sender.hasPermission("opguard.admin");
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        boolean isConsole = sender instanceof ConsoleCommandSender;
        if (!hasAdminAccess(sender)) {
            sender.sendMessage(plugin.getCfg().rawMsg("unknown-command-mask"));
            return true;
        }
        if (args.length == 0 || args[0].equalsIgnoreCase("help")) {
            sendHelp(sender);
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "status" -> handleStatus(sender);
            case "whitelist" -> handleWhitelist(sender, isConsole, args);
            case "check" -> handleCheck(sender);
            case "clearops" -> handleClearOps(sender, isConsole);
            case "audit" -> handleAudit(sender, args);
            case "blockcmd" -> handleBlockCmd(sender, args);
            case "fim" -> handleFim(sender, isConsole, args);
            case "discord" -> {
                if (args.length >= 2 && args[1].equalsIgnoreCase("test")) {
                    plugin.getWebhook().sendTest(sender);
                } else {
                    plugin.getCfg().send(sender, "invalid-usage", "%usage%", "/opguard discord test");
                }
            }
            case "resetauth" -> handleResetAuth(sender, isConsole, args);
            case "reload" -> {
                plugin.getCfg().reload();
                plugin.getCfg().send(sender, "reloaded");
            }
            default -> sendHelp(sender);
        }
        return true;
    }

    private void sendHelp(CommandSender s) {
        s.sendMessage("§8§m----------------------------------------");
        s.sendMessage("§b§lOpGuard v" + plugin.getDescription().getVersion() + " §7by sc0la §8(Zero-Trust Suite)");
        s.sendMessage(" §e/opguard status §7- Security overview & module states");
        s.sendMessage(" §e/opguard whitelist <add|remove|list|clear> [player] §7- Verified OPs");
        s.sendMessage(" §e/opguard check §7- Audit active operators against whitelist");
        s.sendMessage(" §e/opguard clearops §7- Strip OP from all operators (console)");
        s.sendMessage(" §e/opguard fim <review|check|accept|reject> §7- Plugin JAR SHA-256 FIM");
        s.sendMessage(" §e/opguard discord test §7- Send a live test embed to Discord webhook");
        s.sendMessage(" §e/opguard audit [count] §7- View recent security audit entries");
        s.sendMessage(" §e/opguard blockcmd <add|remove|list> [cmd] §7- Blocked commands");
        s.sendMessage(" §e/opguard resetauth <player> §7- Reset Staff PIN/2FA/Lockout (console)");
        s.sendMessage(" §e/opguard reload §7- Reload configuration & messages");
        s.sendMessage(" §e/op <p> §8| §e/deop <p> §8| §e/tempop <p> <dur> [reason]");
        s.sendMessage(" §e/opsetup <pin|totp|confirm|backup> §8| §e/opauth <code> §8| §e/oplock");
        s.sendMessage("§8§m----------------------------------------");
    }

    private void handleStatus(CommandSender s) {
        int wl = plugin.getStore().whitelisted().size();
        int temp = plugin.getStore().activeTempOps().size();
        int ops = Bukkit.getOperators().size();
        int locked = plugin.getAuth().getQuarantinedCount();
        boolean authOn = plugin.getConfig().getBoolean("auth.enabled", true);
        boolean wgOn = plugin.getConfig().getBoolean("security.wildcard-guard.enabled", true);
        boolean cmdOn = plugin.getConfig().getBoolean("command-guard.enabled", true);
        boolean itemOn = plugin.getConfig().getBoolean("item-guard.enabled", true);
        boolean fimOn = plugin.getConfig().getBoolean("fim.enabled", true);
        boolean whOn = plugin.getConfig().getBoolean("discord-webhook.enabled", false);

        s.sendMessage("§b§l[OpGuard Status] §aACTIVE §7(v" + plugin.getDescription().getVersion() + " by sc0la)");
        s.sendMessage(" §7Verified OPs: §a" + wl + " §8| §7TempOPs: §e" + temp
                + " §8| §7Server OPs: §f" + ops + " §8| §7Quarantined: §c" + locked);
        s.sendMessage(" §7Modules: §fAuth=" + flag(authOn) + " §fWildcard=" + flag(wgOn)
                + " §fCmdGuard=" + flag(cmdOn) + " §fItemGuard=" + flag(itemOn)
                + " §fFIM=" + flag(fimOn) + " §fDiscord=" + flag(whOn));
    }

    private static String flag(boolean b) {
        return b ? "§aON" : "§cOFF";
    }

    private void handleWhitelist(CommandSender s, boolean isConsole, String[] args) {
        if (args.length < 2) {
            plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard whitelist <add|remove|list|clear> [player]");
            return;
        }
        String action = args[1].toLowerCase(Locale.ROOT);
        if (action.equals("list")) {
            s.sendMessage("§b§lVerified OP Whitelist:");
            var list = plugin.getStore().whitelisted();
            if (list.isEmpty()) {
                s.sendMessage(" §7(Empty — add operators from console with /opguard whitelist add <player>)");
            } else {
                for (OperatorStore.OperatorRecord r : list) {
                    String authBadge = r.hasTotp() ? "§a[2FA]" : (r.hasPin() ? "§b[PIN]" : "§e[NO-AUTH]");
                    s.sendMessage(" §8• §f" + r.name + " §7(" + r.uuid + ") " + authBadge);
                }
            }
            return;
        }

        if (plugin.getConfig().getBoolean("security.console-only-whitelist", true) && !isConsole) {
            plugin.getCfg().send(s, "console-only");
            return;
        }

        switch (action) {
            case "add" -> {
                if (args.length < 3) {
                    plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard whitelist add <player>");
                    return;
                }
                UUID uuid = CompatUtil.resolveKnownUuid(args[2], plugin.getStore());
                if (uuid == null) {
                    plugin.getCfg().send(s, "player-not-found", "%player%", args[2]);
                    return;
                }
                OfflinePlayer ofp = Bukkit.getOfflinePlayer(uuid);
                String name = ofp.getName() != null ? ofp.getName() : args[2];
                plugin.getStore().addWhitelisted(uuid, name, s.getName());
                plugin.getAudit().log(AuditLogger.Severity.INFO, "WHITELIST_ADD",
                        s.getName() + " added " + name + " (" + uuid + ") to verified OP whitelist.");
                s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§aAdded §e" + name + " §7(" + uuid + ") §ato verified OP whitelist.");
            }
            case "remove" -> {
                if (args.length < 3) {
                    plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard whitelist remove <player>");
                    return;
                }
                UUID uuid = CompatUtil.resolveKnownUuid(args[2], plugin.getStore());
                if (uuid == null || !plugin.getStore().removeWhitelisted(uuid)) {
                    s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§cPlayer not found in verified whitelist: " + args[2]);
                    return;
                }
                OfflinePlayer ofp = Bukkit.getOfflinePlayer(uuid);
                if (ofp.isOp()) ofp.setOp(false);
                var rec = plugin.getStore().get(uuid);
                if (rec != null) {
                    rec.suspendedOp = false;
                    plugin.getStore().saveAsync();
                }
                Player online = Bukkit.getPlayer(uuid);
                if (online != null) {
                    plugin.getAuth().clearOnQuit(online);
                    online.resetTitle();
                    online.updateCommands();
                }
                plugin.getAudit().log(AuditLogger.Severity.WARN, "WHITELIST_REMOVE",
                        s.getName() + " removed " + args[2] + " (" + uuid + ") from verified OP whitelist and revoked OP.");
                s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§eRemoved §f" + args[2] + " §efrom whitelist and revoked OP.");
            }
            case "clear" -> {
                plugin.getStore().clearWhitelist();
                plugin.getAudit().log(AuditLogger.Severity.WARN, "WHITELIST_CLEAR",
                        s.getName() + " cleared the verified OP whitelist.");
                s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§eVerified OP whitelist cleared.");
            }
            default -> plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard whitelist <add|remove|list|clear> [player]");
        }
    }

    private void handleCheck(CommandSender s) {
        s.sendMessage("§b§lOperator Audit Check:");
        var ops = Bukkit.getOperators();
        if (ops.isEmpty()) {
            s.sendMessage(" §7No operators currently present on this server.");
            return;
        }
        for (OfflinePlayer ofp : ops) {
            UUID id = ofp.getUniqueId();
            String name = ofp.getName() != null ? ofp.getName() : id.toString();
            String status;
            if (plugin.getStore().isWhitelisted(id)) status = "§a✔ VERIFIED";
            else if (plugin.getStore().isAllowedOp(id)) status = "§e⏱ TEMP-OP";
            else status = "§c✖ UNAUTHORIZED";
            s.sendMessage(" §8• §f" + name + " §8» " + status);
        }
    }

    private void handleClearOps(CommandSender s, boolean isConsole) {
        if (!isConsole) {
            plugin.getCfg().send(s, "console-only");
            return;
        }
        int count = 0;
        for (OfflinePlayer ofp : Bukkit.getOperators()) {
            ofp.setOp(false);
            var rec = plugin.getStore().get(ofp.getUniqueId());
            if (rec != null) rec.suspendedOp = false;
            Player online = Bukkit.getPlayer(ofp.getUniqueId());
            if (online != null) {
                plugin.getAuth().clearOnQuit(online);
                online.resetTitle();
                online.updateCommands();
            }
            count++;
        }
        plugin.getStore().saveAsync();
        plugin.getAudit().log(AuditLogger.Severity.WARN, "CLEAR_ALL_OPS",
                "Console revoked OP status from " + count + " operators.");
        s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§eRevoked OP status from §f" + count + " §eoperators.");
    }

    private boolean canModifyFim(CommandSender s, boolean isConsole) {
        if (isConsole) return true;
        if (!(s instanceof Player p)) return false;
        if (!plugin.getConfig().getBoolean("fim.allow-ingame-verified-review", true)) return false;
        return plugin.getSecurity().canUsePrivileged(p) || (p.hasPermission("opguard.admin") && !plugin.getAuth().isQuarantined(p.getUniqueId()));
    }

    private void handleFim(CommandSender s, boolean isConsole, String[] args) {
        String action = args.length >= 2 ? args[1].toLowerCase(Locale.ROOT) : "review";
        switch (action) {
            case "review", "list" -> {
                List<PluginIntegrityMonitor.FimChange> changes = plugin.getFim().getPendingChanges();
                if (changes.isEmpty()) changes = plugin.getFim().scan(false);
                sendFimReviewList(s, changes);
            }
            case "check" -> {
                List<PluginIntegrityMonitor.FimChange> changes = plugin.getFim().scan(false);
                sendFimReviewList(s, changes);
            }
            case "accept" -> {
                if (!canModifyFim(s, isConsole)) {
                    plugin.getCfg().send(s, "console-only");
                    return;
                }
                if (args.length < 3 || args[2].equalsIgnoreCase("all")) {
                    int n = plugin.getFim().acceptAll(s.getName());
                    s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§a✔ FIM baseline updated (" + n + " change(s) accepted).");
                } else {
                    String target = args[2];
                    if (plugin.getFim().acceptFile(target, s.getName())) {
                        s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§a✔ Accepted new SHA-256 fingerprint for §f" + target + "§a.");
                        List<PluginIntegrityMonitor.FimChange> rem = plugin.getFim().getPendingChanges();
                        if (!rem.isEmpty() && s instanceof Player) {
                            sendFimReviewList(s, rem);
                        }
                    } else {
                        s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§cNo pending FIM change found for: §e" + target);
                    }
                }
            }
            case "reject" -> {
                if (!canModifyFim(s, isConsole)) {
                    plugin.getCfg().send(s, "console-only");
                    return;
                }
                if (args.length < 3) {
                    plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard fim reject <plugin.jar>");
                    return;
                }
                String res = plugin.getFim().rejectFile(args[2], s.getName());
                if (res == null) {
                    s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§cNo pending FIM change found for: §e" + args[2]);
                } else {
                    s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§c✖ Rejected §f" + args[2] + "§7: §e" + res);
                }
            }
            default -> plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard fim <review|check|accept [file|all]|reject <file>>");
        }
    }

    @SuppressWarnings("deprecation")
    private void sendFimReviewList(CommandSender s, List<PluginIntegrityMonitor.FimChange> changes) {
        if (changes.isEmpty()) {
            s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§a✔ FIM Check OK: All plugin JARs match SHA-256 baseline.");
            return;
        }
        s.sendMessage("§8§m----------------------------------------");
        s.sendMessage("§b§l[OpGuard FIM] §c" + changes.size() + " plugin fingerprint change(s) pending:");
        if (s instanceof Player p) {
            boolean it = plugin.getConfig().getString("language", "en").equalsIgnoreCase("it");
            for (PluginIntegrityMonitor.FimChange c : changes) {
                String tagColor = switch (c.type()) {
                    case ADDED -> "§e[NEW] ";
                    case MODIFIED -> "§c[MOD] ";
                    case REMOVED -> "§7[DEL] ";
                };
                TextComponent line = new TextComponent(" §8• " + tagColor);

                TextComponent nameComp = new TextComponent("§f" + c.fileName());
                nameComp.setHoverEvent(new HoverEvent(HoverEvent.Action.SHOW_TEXT,
                        new ComponentBuilder("§7Type: §e" + c.type()
                                + "\n§7Old SHA-256: §f" + c.shortOld()
                                + "\n§7New SHA-256: §a" + c.shortNew()
                                + "\n§a" + (it ? "Clicca sul nome per ACCETTARE questo fingerprint!" : "Click filename to ACCEPT this fingerprint!")).create()));
                nameComp.setClickEvent(new ClickEvent(ClickEvent.Action.RUN_COMMAND, "/opguard fim accept " + c.fileName()));
                line.addExtra(nameComp);

                line.addExtra(new TextComponent("  "));

                TextComponent acc = new TextComponent(it ? "§a§l[✔ ACCETTA]" : "§a§l[✔ ACCEPT]");
                acc.setHoverEvent(new HoverEvent(HoverEvent.Action.SHOW_TEXT,
                        new ComponentBuilder(it ? "§aSalva il nuovo SHA-256 di §f" + c.fileName() : "§aAccept new SHA-256 for §f" + c.fileName()).create()));
                acc.setClickEvent(new ClickEvent(ClickEvent.Action.RUN_COMMAND, "/opguard fim accept " + c.fileName()));
                line.addExtra(acc);

                line.addExtra(new TextComponent(" "));

                TextComponent rej = new TextComponent(it ? "§c§l[✖ RIFIUTA]" : "§c§l[✖ REJECT]");
                rej.setHoverEvent(new HoverEvent(HoverEvent.Action.SHOW_TEXT,
                        new ComponentBuilder(it ? "§cRifiuta & metti in quarantena §f" + c.fileName() : "§cReject & quarantine §f" + c.fileName()).create()));
                rej.setClickEvent(new ClickEvent(ClickEvent.Action.RUN_COMMAND, "/opguard fim reject " + c.fileName()));
                line.addExtra(rej);

                p.spigot().sendMessage(line);
            }

            TextComponent footer = new TextComponent(" ");
            TextComponent allBtn = new TextComponent(it ? "§a§l[✔ ACCETTA TUTTI (" + changes.size() + ")]" : "§a§l[✔ ACCEPT ALL (" + changes.size() + ")]");
            allBtn.setHoverEvent(new HoverEvent(HoverEvent.Action.SHOW_TEXT,
                    new ComponentBuilder(it ? "§aAggiorna la baseline SHA-256 per tutti i plugin" : "§aUpdate SHA-256 baseline for all plugins").create()));
            allBtn.setClickEvent(new ClickEvent(ClickEvent.Action.RUN_COMMAND, "/opguard fim accept all"));
            footer.addExtra(allBtn);
            p.spigot().sendMessage(footer);
        } else {
            for (PluginIntegrityMonitor.FimChange c : changes) {
                s.sendMessage(" §e• " + c.summaryLine());
            }
            s.sendMessage(" §7Run: §fopguard fim accept <file.jar|all> §7or §fopguard fim reject <file.jar>");
        }
        s.sendMessage("§8§m----------------------------------------");
    }

    @SuppressWarnings("deprecation")
    public static void sendFimNotificationIfPending(OpGuardPlugin plugin, Player p) {
        if (p == null || !p.isOnline()) return;
        if (!plugin.getConfig().getBoolean("fim.enabled", true)) return;
        if (!plugin.getFim().hasPendingChanges()) return;
        if (!p.hasPermission("opguard.admin") && !plugin.getSecurity().canUsePrivileged(p)) return;

        int n = plugin.getFim().getPendingChanges().size();
        boolean it = plugin.getConfig().getString("language", "en").equalsIgnoreCase("it");
        TextComponent msg = new TextComponent(plugin.getCfg().rawMsg("prefix")
                + (it ? "§c§lFIM: §e" + n + " plugin con fingerprint modificato! " : "§c§lFIM: §e" + n + " plugin fingerprint change(s) pending! "));
        TextComponent btn = new TextComponent(it ? "§b§l[Clicca per Rivedere]" : "§b§l[Click to Review]");
        btn.setHoverEvent(new HoverEvent(HoverEvent.Action.SHOW_TEXT,
                new ComponentBuilder(it ? "§7Apre la lista cliccabile (/opguard fim review)" : "§7Open clickable FIM review (/opguard fim review)").create()));
        btn.setClickEvent(new ClickEvent(ClickEvent.Action.RUN_COMMAND, "/opguard fim review"));
        msg.addExtra(btn);
        p.spigot().sendMessage(msg);
    }

    private void handleAudit(CommandSender s, String[] args) {
        int count = 10;
        if (args.length >= 2) {
            try { count = Math.min(50, Math.max(1, Integer.parseInt(args[1]))); } catch (NumberFormatException ignored) {}
        }
        s.sendMessage("§b§lRecent Security Audit Entries (last " + count + "):");
        var entries = plugin.getAudit().getRecent(count);
        if (entries.isEmpty()) {
            s.sendMessage(" §7No audit events recorded yet.");
            return;
        }
        for (String line : entries) s.sendMessage(" §7" + line);
    }

    private void handleBlockCmd(CommandSender s, String[] args) {
        if (args.length < 2) {
            plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard blockcmd <add|remove|list> [cmd]");
            return;
        }
        switch (args[1].toLowerCase(Locale.ROOT)) {
            case "list" -> s.sendMessage("§b§lBlocked Commands: §f" + String.join(", ", plugin.getCfg().getBlockedCommands()));
            case "add" -> {
                if (args.length < 3) return;
                plugin.getCfg().addBlockedCommand(args[2]);
                s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§aBlocked command added: §e/" + args[2].replaceFirst("^/", ""));
            }
            case "remove" -> {
                if (args.length < 3) return;
                boolean ok = plugin.getCfg().removeBlockedCommand(args[2]);
                s.sendMessage(plugin.getCfg().rawMsg("prefix") + (ok ? "§eRemoved blocked command." : "§cCommand not found."));
            }
            default -> plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard blockcmd <add|remove|list> [cmd]");
        }
    }

    private void handleResetAuth(CommandSender s, boolean isConsole, String[] args) {
        if (!isConsole) {
            plugin.getCfg().send(s, "console-only");
            return;
        }
        if (args.length < 2) {
            plugin.getCfg().send(s, "invalid-usage", "%usage%", "/opguard resetauth <player>");
            return;
        }
        UUID uuid = CompatUtil.resolveKnownUuid(args[1], plugin.getStore());
        var rec = uuid != null ? plugin.getStore().get(uuid) : null;
        if (rec == null) {
            plugin.getCfg().send(s, "player-not-found", "%player%", args[1]);
            return;
        }
        rec.pinHash = "";
        rec.pinSalt = "";
        rec.totpSecret = "";
        rec.totpEnabled = false;
        rec.lastTotpStep = -1L;
        rec.backupCodeHashes.clear();
        rec.trustedIp = "";
        rec.sessionExpiresAt = 0L;
        rec.failedAttempts = 0;
        rec.lastFailedAttemptMs = 0L;
        rec.lockoutUntilMs = 0L;
        plugin.getStore().saveAsync();
        plugin.getAudit().log(AuditLogger.Severity.WARN, "AUTH_RESET",
                "Console reset PIN/2FA/Lockout credentials for " + rec.name);
        s.sendMessage(plugin.getCfg().rawMsg("prefix") + "§aReset PIN/2FA/Lockout for §e" + rec.name + "§a.");
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        if (!hasAdminAccess(sender)) return List.of();
        if (args.length == 1) {
            String pref = args[0].toLowerCase(Locale.ROOT);
            return List.of("help", "status", "whitelist", "check", "clearops", "fim", "discord", "audit", "blockcmd", "resetauth", "reload")
                    .stream().filter(s -> s.startsWith(pref)).toList();
        }
        if (args.length == 2) {
            if (args[0].equalsIgnoreCase("whitelist")) return List.of("add", "remove", "list", "clear");
            if (args[0].equalsIgnoreCase("blockcmd")) return List.of("add", "remove", "list");
            if (args[0].equalsIgnoreCase("fim")) return List.of("review", "check", "accept", "reject");
            if (args[0].equalsIgnoreCase("discord")) return List.of("test");
            if (args[0].equalsIgnoreCase("audit")) return List.of("5", "10", "25");
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("whitelist")) {
            String pref = args[2].toLowerCase(Locale.ROOT);
            return Bukkit.getOnlinePlayers().stream().map(Player::getName)
                    .filter(n -> n.toLowerCase(Locale.ROOT).startsWith(pref)).toList();
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("fim")
                && (args[1].equalsIgnoreCase("accept") || args[1].equalsIgnoreCase("reject"))) {
            String pref = args[2].toLowerCase(Locale.ROOT);
            List<String> opts = new ArrayList<>();
            if (args[1].equalsIgnoreCase("accept")) opts.add("all");
            for (var c : plugin.getFim().getPendingChanges()) opts.add(c.fileName());
            return opts.stream().filter(s -> s.toLowerCase(Locale.ROOT).startsWith(pref)).toList();
        }
        return List.of();
    }
}
