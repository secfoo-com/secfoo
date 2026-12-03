package com.secfoo.probe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Immutable configuration resolved from environment variables and optional agent arguments.
 */
public final class ProbeConfig {
    public static final String PROBE_VERSION = "0.1.0";
    public static final double DEFAULT_FLUSH_SECONDS = 10.0;
    public static final double MIN_FLUSH_SECONDS = 0.05;
    public static final double MAX_FLUSH_SECONDS = 3600.0;
    public static final long WATCHLIST_RECHECK_MS = 30_000L;

    public final boolean enabled;
    public final String sensorAddr;
    public final String eventsOut;
    public final String watchlistPath;
    public final double flushSeconds;
    public final String sensorKey;
    public final String apiKey;
    public final String project;
    public final String app;
    public final String env;
    public final String appRoot;
    public final long watchlistRecheckMs;

    private ProbeConfig(
            boolean enabled,
            String sensorAddr,
            String eventsOut,
            String watchlistPath,
            double flushSeconds,
            String sensorKey,
            String apiKey,
            String project,
            String app,
            String env,
            String appRoot,
            long watchlistRecheckMs) {
        this.enabled = enabled;
        this.sensorAddr = sensorAddr;
        this.eventsOut = eventsOut;
        this.watchlistPath = watchlistPath;
        this.flushSeconds = flushSeconds;
        this.sensorKey = sensorKey;
        this.apiKey = apiKey;
        this.project = project;
        this.app = app;
        this.env = env;
        this.appRoot = appRoot;
        this.watchlistRecheckMs = watchlistRecheckMs;
    }

    public static ProbeConfig fromEnv(String agentArgs) {
        return fromMap(System.getenv(), agentArgs);
    }

    static ProbeConfig fromMap(Map<String, String> envMap, String agentArgs) {
        Map<String, String> args = parseAgentArgs(agentArgs);
        boolean enabled = "1".equals(trimOrNull(envMap.get("SECFOO_SENSOR")));
        String sensorAddr = firstNonEmpty(envMap.get("SECFOO_SENSOR_ADDR"), args.get("addr"));
        String eventsOut = firstNonEmpty(envMap.get("SECFOO_EVENTS_OUT"), args.get("out"));
        String watchlist = firstNonEmpty(envMap.get("SECFOO_WATCHLIST"), args.get("watchlist"));
        double flush = parseFlushSeconds(firstNonEmpty(envMap.get("SECFOO_FLUSH_INTERVAL"), args.get("flush")));
        String sensorKey = trimOrNull(envMap.get("SECFOO_SENSOR_KEY"));
        String apiKey = resolveApiKey(envMap);
        String project = firstNonEmpty(envMap.get("SECFOO_PROJECT"), args.get("project"));
        String app = firstNonEmpty(envMap.get("SECFOO_APP"), args.get("app"));
        String deployEnv = firstNonEmpty(envMap.get("SECFOO_ENV"), args.get("env"));
        String appRoot = firstNonEmpty(envMap.get("SECFOO_APP_ROOT"), System.getProperty("user.dir"));
        long recheckMs = parseRecheckMs(trimOrNull(envMap.get("SECFOO_WATCHLIST_RECHECK_SECONDS")));
        return new ProbeConfig(
                enabled, sensorAddr, eventsOut, watchlist, flush, sensorKey, apiKey, project, app, deployEnv, appRoot,
                recheckMs);
    }

    private static long parseRecheckMs(String raw) {
        if (raw == null) {
            return WATCHLIST_RECHECK_MS;
        }
        try {
            double secs = Double.parseDouble(raw);
            if (Double.isNaN(secs) || Double.isInfinite(secs) || secs <= 0.0) {
                return WATCHLIST_RECHECK_MS;
            }
            return Math.max(50L, (long) (secs * 1000.0));
        } catch (NumberFormatException e) {
            return WATCHLIST_RECHECK_MS;
        }
    }

    public static double clampFlushSeconds(double value) {
        if (Double.isNaN(value) || Double.isInfinite(value) || value <= 0.0) {
            return DEFAULT_FLUSH_SECONDS;
        }
        return Math.min(Math.max(value, MIN_FLUSH_SECONDS), MAX_FLUSH_SECONDS);
    }

    private static double parseFlushSeconds(String raw) {
        if (raw == null) {
            return DEFAULT_FLUSH_SECONDS;
        }
        try {
            return clampFlushSeconds(Double.parseDouble(raw));
        } catch (NumberFormatException e) {
            return DEFAULT_FLUSH_SECONDS;
        }
    }

    private static String resolveApiKey(Map<String, String> envMap) {
        String file = trimOrNull(envMap.get("SECFOO_API_KEY_FILE"));
        if (file != null) {
            try {
                Path path = Paths.get(file);
                if (Files.isRegularFile(path)) {
                    String content = new String(Files.readAllBytes(path), StandardCharsets.UTF_8).trim();
                    if (!content.isEmpty()) {
                        return content;
                    }
                }
            } catch (IOException ignored) {
                // Fail-open: fall back to SECFOO_API_KEY
            }
        }
        return trimOrNull(envMap.get("SECFOO_API_KEY"));
    }

    private static Map<String, String> parseAgentArgs(String agentArgs) {
        if (agentArgs == null || agentArgs.trim().isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, String> out = new HashMap<String, String>();
        for (String part : agentArgs.split(",")) {
            int eq = part.indexOf('=');
            if (eq > 0 && eq < part.length() - 1) {
                out.put(part.substring(0, eq).trim(), part.substring(eq + 1).trim());
            }
        }
        return out;
    }

    private static String firstNonEmpty(String a, String b) {
        String va = trimOrNull(a);
        return va != null ? va : trimOrNull(b);
    }

    private static String trimOrNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
