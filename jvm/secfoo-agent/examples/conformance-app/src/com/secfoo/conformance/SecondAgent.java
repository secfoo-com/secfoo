package com.secfoo.conformance;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Minimal second -javaagent used in tests to prove coexistence with other agents (#74).
 */
public final class SecondAgent {
    public static final AtomicInteger TRANSFORMED_COUNT = new AtomicInteger(0);

    private SecondAgent() {}

    public static void premain(String args, Instrumentation inst) {
        inst.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(
                    ClassLoader loader,
                    String className,
                    Class<?> classBeingRedefined,
                    ProtectionDomain protectionDomain,
                    byte[] classfileBuffer) {
                if (className != null && className.startsWith("com/secfoo/conformance/")) {
                    TRANSFORMED_COUNT.incrementAndGet();
                }
                return null;
            }
        });
    }
}
