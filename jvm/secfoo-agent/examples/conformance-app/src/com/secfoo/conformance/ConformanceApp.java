package com.secfoo.conformance;

import com.secfoo.probe.SecfooContext;
import org.apache.logging.log4j.core.lookup.JndiLookup;

/**
 * Pure-JDK sample app implementing the #73 conformance contract.
 */
public final class ConformanceApp {
    private ConformanceApp() {}

    public static volatile int sink;

    public static void main(String[] args) throws Exception {
        String step = System.getenv("SECFOO_CONFORMANCE_STEP");
        if (step == null || step.isEmpty()) {
            step = "call";
        }
        final String sentinel = System.getenv("SECFOO_CONFORMANCE_SENTINEL");
        final String secret = sentinel != null ? sentinel : "";
        final JndiLookup jndi = new JndiLookup();

        if ("call".equals(step)) {
            for (int i = 0; i < 3; i++) {
                sink += Vulnerable.parse("payload").length();
            }
        } else if ("nocall".equals(step)) {
            for (int i = 0; i < 3; i++) {
                sink += Vulnerable.safe("payload").length();
            }
        } else if ("request".equals(step)) {
            final String concretePath = "/users/8675309?token=" + secret;
            final String authHeader = "Bearer " + secret;
            SecfooContext.runWithRoute("GET", "/users/{id}", "authenticated", new Runnable() {
                @Override
                public void run() {
                    sink += Vulnerable.parse(concretePath + authHeader).length();
                    sink += jndi.lookup("${jndi:ldap://127.0.0.1/" + secret + "}").length();
                }
            });
        } else if ("slow".equals(step)) {
            long deadline = System.nanoTime() + 1_500_000_000L;
            while (System.nanoTime() < deadline) {
                sink += Vulnerable.parse("payload").length();
                Thread.sleep(50L);
            }
        } else if ("loop".equals(step)) {
            String nRaw = System.getenv("SECFOO_CONFORMANCE_N");
            int n = (nRaw != null && !nRaw.isEmpty()) ? Integer.parseInt(nRaw) : 100000;
            int acc = 0;
            for (int i = 0; i < n; i++) {
                acc += Vulnerable.parse("payload").length();
            }
            sink = acc;
        } else {
            System.err.println("unknown step: " + step);
            System.exit(2);
            return;
        }
        System.out.println("conformance step " + step + " ok");
    }
}
