package com.secfoo.probe;

import java.lang.instrument.Instrumentation;

/**
 * JVM -javaagent entry point (#74).
 *
 * Rule 0: completely inert unless SECFOO_SENSOR=1 is set in the environment.
 * Zero threads, zero ClassFileTransformers, zero sockets, and zero files are
 * created when disabled.
 */
public final class SecfooAgent {
    private static volatile boolean initialized = false;

    private SecfooAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        bootstrap(agentArgs, inst);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        bootstrap(agentArgs, inst);
    }

    private static synchronized void bootstrap(String agentArgs, Instrumentation inst) {
        if (initialized) {
            return;
        }
        try {
            ProbeConfig config = ProbeConfig.fromEnv(agentArgs);
            if (!config.enabled) {
                return;
            }
            initialized = true;
            WatchlistManager watchlist = new WatchlistManager(config.watchlistPath, config.watchlistRecheckMs);
            watchlist.reloadIfNeeded(true);
            Transport transport = Transport.fromConfig(config);
            ProbeRuntime runtime = new ProbeRuntime(config, inst, watchlist, transport);
            SecfooTransformer transformer = new SecfooTransformer(watchlist, runtime);
            inst.addTransformer(transformer, inst.isRetransformClassesSupported());
            runtime.start();
        } catch (Throwable t) {
            // Fail-open: never abort JVM startup
            System.err.println("[secfoo-jvm-probe] init failed (fail-open): " + t);
        }
    }
}
