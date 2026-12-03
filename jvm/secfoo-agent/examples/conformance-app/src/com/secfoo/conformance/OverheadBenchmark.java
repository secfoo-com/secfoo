package com.secfoo.conformance;

/**
 * Standalone overhead microbenchmark measuring per-call latency of a watched JVM method.
 */
public final class OverheadBenchmark {
    public static volatile int sink = 0;

    private OverheadBenchmark() {}

    public static void main(String[] args) {
        int warmup = 50_000;
        int small = 200_000;
        int large = 1_000_000;

        for (int i = 0; i < warmup; i++) {
            sink += Vulnerable.parse("payload").length();
        }

        long t0 = System.nanoTime();
        for (int i = 0; i < small; i++) {
            sink += Vulnerable.parse("payload").length();
        }
        long t1 = System.nanoTime();

        long t2 = System.nanoTime();
        for (int i = 0; i < large; i++) {
            sink += Vulnerable.parse("payload").length();
        }
        long t3 = System.nanoTime();

        double marginalNs = (double) ((t3 - t2) - (t1 - t0)) / (large - small);
        System.out.printf("marginal_us=%.4f%n", marginalNs / 1000.0);
    }
}
