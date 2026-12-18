package me.sc0la.opguard;

import me.sc0la.opguard.auth.AuthSessionManager;
import me.sc0la.opguard.command.*;
import me.sc0la.opguard.config.ConfigManager;
import me.sc0la.opguard.listener.SecurityListener;
import me.sc0la.opguard.security.PluginIntegrityMonitor;
import me.sc0la.opguard.security.SecurityEngine;
import me.sc0la.opguard.storage.AuditLogger;
import me.sc0la.opguard.storage.OperatorStore;
import me.sc0la.opguard.util.LogRedactionFilter;
import me.sc0la.opguard.webhook.DiscordWebhookService;
import org.bukkit.Bukkit;
import org.bukkit.command.PluginCommand;
import org.bukkit.command.TabExecutor;
import org.bukkit.plugin.java.JavaPlugin;

public final class OpGuardPlugin extends JavaPlugin {
    private ConfigManager cfg;
    private OperatorStore store;
    private AuditLogger audit;
    private DiscordWebhookService webhook;
    private AuthSessionManager auth;
    private SecurityEngine security;
    private PluginIntegrityMonitor fim;

    @Override
    public void onEnable() {
        this.cfg = new ConfigManager(this);
        this.store = new OperatorStore(this);
        this.audit = new AuditLogger(this);
        this.webhook = new DiscordWebhookService(this);
        this.auth = new AuthSessionManager(this);
        this.security = new SecurityEngine(this);
        this.fim = new PluginIntegrityMonitor(this);

        if (getConfig().getBoolean("security.redact-sensitive-logs", true)) {
            LogRedactionFilter.install();
        }

        Bukkit.getPluginManager().registerEvents(new SecurityListener(this), this);

        register("opguard", new OpGuardCommand(this));
        register("op", new OpCommand(this));
        register("deop", new DeOpCommand(this));
        register("tempop", new TempOpCommand(this));
        register("opauth", new OpAuthCommand(this));
        register("opsetup", new OpSetupCommand(this));
        register("oplock", new OpLockCommand(this));

        long sweepTicks = Math.max(20L, getConfig().getLong("security.periodic-audit-ticks", 40L));
        Bukkit.getScheduler().runTaskTimer(this, () -> security.auditAll(), sweepTicks, sweepTicks);
        Bukkit.getScheduler().runTaskTimer(this, () -> auth.tickOneSecond(), 20L, 20L);

        if (getConfig().getBoolean("fim.enabled", true)
                && getConfig().getBoolean("fim.check-on-startup", true)) {
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> fim.checkAndUpdateBaseline(false));
        }

        audit.log(AuditLogger.Severity.INFO, "STARTUP",
                "OpGuard v" + getDescription().getVersion() + " by sc0la enabled (Verified OPs: " + store.whitelisted().size() + ")");
    }

    @Override
    public void onDisable() {
        if (store != null) store.saveSync();
    }

    private void register(String name, TabExecutor exec) {
        PluginCommand pc = getCommand(name);
        if (pc != null) {
            pc.setExecutor(exec);
            pc.setTabCompleter(exec);
        }
    }

    public ConfigManager getCfg() { return cfg; }
    public OperatorStore getStore() { return store; }
    public AuditLogger getAudit() { return audit; }
    public DiscordWebhookService getWebhook() { return webhook; }
    public AuthSessionManager getAuth() { return auth; }
    public SecurityEngine getSecurity() { return security; }
    public PluginIntegrityMonitor getFim() { return fim; }
}
