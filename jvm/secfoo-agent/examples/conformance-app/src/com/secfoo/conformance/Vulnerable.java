package com.secfoo.conformance;

public final class Vulnerable {
    private Vulnerable() {}

    public static String parse(String text) {
        return text == null ? "" : text.toUpperCase();
    }

    public static String safe(String text) {
        return text == null ? "" : text;
    }
}
