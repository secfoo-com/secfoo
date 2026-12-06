package com.secfoo.conformance;

import org.apache.logging.log4j.core.lookup.JndiLookup;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Verifies Instrumentation.retransformClasses when SECFOO_WATCHLIST updates after
 * the watched class has already been loaded (#74).
 */
public final class RetransformApp {
    private RetransformApp() {}

    public static void main(String[] args) throws Exception {
        // Load JndiLookup BEFORE it appears in the watchlist.
        JndiLookup jndi = new JndiLookup();
        jndi.lookup("before-reload");

        String wlPathStr = System.getenv("SECFOO_WATCHLIST");
        if (wlPathStr == null || wlPathStr.isEmpty()) {
            throw new IllegalStateException("SECFOO_WATCHLIST must be set");
        }
        Path wlPath = Paths.get(wlPathStr);
        String updated = "{\"version\":1,\"generated_at\":\"2026-12-03T00:00:00Z\",\"entries\":[{"
                + "\"finding_fingerprint\":\"fp-retransform\",\"ecosystem\":\"Maven\","
                + "\"package\":\"org.apache.logging.log4j:log4j-core\",\"version\":\"2.14.1\","
                + "\"granularity\":\"symbol\",\"symbols\":[\"org.apache.logging.log4j.core.lookup.JndiLookup#lookup\"]"
                + "}]}";
        Thread.sleep(50L);
        Files.write(wlPath, updated.getBytes(StandardCharsets.UTF_8));

        // Wait for the background flusher to reload the watchlist and retransform JndiLookup.
        Thread.sleep(500L);

        jndi.lookup("after-reload-1");
        jndi.lookup("after-reload-2");
        System.out.println("retransform ok");
    }
}
