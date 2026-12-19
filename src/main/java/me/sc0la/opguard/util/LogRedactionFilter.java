package me.sc0la.opguard.util;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.filter.AbstractFilter;
import org.apache.logging.log4j.message.Message;

import java.util.Locale;

/**
 * Redacts / blocks server console & file log lines that would expose Staff PINs or 2FA codes
 * (e.g., "Player issued server command: /opauth 123456" or "/opsetup pin ...").
 */
public final class LogRedactionFilter extends AbstractFilter {

    private static LogRedactionFilter installed;

    public static void install() {
        try {
            if (installed != null) return;
            org.apache.logging.log4j.Logger root = LogManager.getRootLogger();
            if (root instanceof Logger coreLogger) {
                installed = new LogRedactionFilter();
                coreLogger.addFilter(installed);
            }
        } catch (Throwable ignored) {
            // Gracefully skip on platforms without Log4j2 core
        }
    }

    private Result checkText(String msg) {
        if (msg == null || msg.isEmpty()) return Result.NEUTRAL;
        String lower = msg.toLowerCase(Locale.ROOT);
        if (lower.contains("issued server command:")) {
            if (lower.contains("/opauth ")
                    || lower.contains("/2fa ")
                    || lower.contains("/staffauth ")
                    || lower.contains("/opsetup pin ")
                    || lower.contains("/opsetup confirm ")
                    || lower.contains("/opsetup confirm-pin ")
                    || lower.contains(":opauth ")
                    || lower.contains(":2fa ")
                    || lower.contains(":staffauth ")
                    || lower.contains(":opsetup pin ")
                    || lower.contains(":opsetup confirm ")
                    || lower.contains(":opsetup confirm-pin ")) {
                return Result.DENY;
            }
        }
        return Result.NEUTRAL;
    }

    @Override
    public Result filter(LogEvent event) {
        return event == null || event.getMessage() == null ? Result.NEUTRAL : checkText(event.getMessage().getFormattedMessage());
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, Message msg, Throwable t) {
        return msg == null ? Result.NEUTRAL : checkText(msg.getFormattedMessage());
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, String msg, Object... params) {
        return checkText(msg);
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, Object msg, Throwable t) {
        return msg == null ? Result.NEUTRAL : checkText(msg.toString());
    }
}
