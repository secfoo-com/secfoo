package com.secfoo.probe;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Per-thread (platform and Java 21 virtual thread) request, job, and auth context (#69).
 *
 * Strictly stores only sanitized route templates and coarse auth classification
 * ("authenticated", "anonymous", "unknown") — never header values, cookie values,
 * query strings, concrete URLs, or user identifiers.
 */
public final class RouteContext {
    private static final Set<String> HTTP_METHODS = new HashSet<String>(
            Arrays.asList("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"));
    private static final Set<String> SESSION_COOKIE_NAMES = new HashSet<String>(Arrays.asList(
            "jsessionid", "session", "sessionid", "session_id", "sid",
            "connect.sid", "phpsessid", "auth", "auth_token", "access_token",
            "jwt", "_session"));
    private static final Pattern UNSAFE_ROUTE = Pattern.compile("://|[?#\\r\\n\\t]");
    private static final Pattern ANGLE_PARAM = Pattern.compile("<(?:[A-Za-z_]\\w*:)?([A-Za-z_]\\w*)>");
    private static final Pattern COLON_PARAM = Pattern.compile("/:[A-Za-z_]\\w*");
    private static final Pattern JOB_UNSAFE = Pattern.compile("[^A-Za-z0-9._:/-]+");

    private static final ThreadLocal<Deque<Frame>> CURRENT = new ThreadLocal<Deque<Frame>>();

    private RouteContext() {}

    public static final class Frame {
        public volatile String route;
        public volatile String auth;
        public volatile Object requestCarrier;
        public volatile boolean resolved;

        Frame(String route, String auth, Object requestCarrier, boolean resolved) {
            this.route = route;
            this.auth = auth;
            this.requestCarrier = requestCarrier;
            this.resolved = resolved;
        }
    }

    public static final class Snapshot {
        public final String route;
        public final String auth;

        Snapshot(String route, String auth) {
            this.route = route;
            this.auth = auth;
        }
    }

    public static void push(String route, String auth, Object requestCarrier) {
        Deque<Frame> stack = CURRENT.get();
        if (stack == null) {
            stack = new ArrayDeque<Frame>(4);
            CURRENT.set(stack);
        }
        String sanitized = (route != null && !route.isEmpty()) ? route : "unknown";
        String safeAuth = normalizeAuth(auth);
        stack.push(new Frame(sanitized, safeAuth, requestCarrier, requestCarrier == null));
    }

    public static void updateCurrent(String route, String auth) {
        Deque<Frame> stack = CURRENT.get();
        if (stack == null || stack.isEmpty()) {
            return;
        }
        Frame frame = stack.peek();
        if (route != null && !route.isEmpty() && !"unknown".equals(route)) {
            frame.route = route;
        }
        if (auth != null && !"unknown".equals(auth)) {
            frame.auth = normalizeAuth(auth);
        }
    }

    public static Frame pop() {
        Deque<Frame> stack = CURRENT.get();
        if (stack == null || stack.isEmpty()) {
            return null;
        }
        Frame popped = stack.pop();
        if (stack.isEmpty()) {
            CURRENT.remove();
        }
        return popped;
    }

    public static Frame peek() {
        Deque<Frame> stack = CURRENT.get();
        return (stack == null || stack.isEmpty()) ? null : stack.peek();
    }

    public static Snapshot currentSnapshot() {
        Frame frame = peek();
        if (frame == null) {
            return new Snapshot("unknown", "unknown");
        }
        if (!frame.resolved && frame.requestCarrier != null) {
            RouteHooks.resolveFrame(frame);
        }
        return new Snapshot(frame.route, frame.auth);
    }

    public static void clear() {
        CURRENT.remove();
    }

    public static String sanitizeRouteTemplate(String method, String template) {
        if (template == null) {
            return "unknown";
        }
        String raw = template.trim();
        if (raw.isEmpty() || raw.length() > 512 || UNSAFE_ROUTE.matcher(raw).find()) {
            return "unknown";
        }
        String normalized = ANGLE_PARAM.matcher(raw).replaceAll("{$1}");
        Matcher colonMatcher = COLON_PARAM.matcher(normalized);
        StringBuffer sb = new StringBuffer();
        while (colonMatcher.find()) {
            String param = colonMatcher.group().substring(2);
            colonMatcher.appendReplacement(sb, "/{" + param + "}");
        }
        colonMatcher.appendTail(sb);
        normalized = sb.toString();

        if (!normalized.startsWith("/")) {
            int i = 0;
            while (i < normalized.length() && normalized.charAt(i) == '/') {
                i++;
            }
            normalized = "/" + normalized.substring(i);
        }
        if (normalized.length() > 1 && normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (normalized.indexOf(' ') >= 0) {
            return "unknown";
        }
        String verb = normalizeMethod(method);
        return verb.isEmpty() ? normalized : verb + " " + normalized;
    }

    public static String sanitizeJobName(String name) {
        if (name == null) {
            return "job:unknown";
        }
        String cleaned = JOB_UNSAFE.matcher(name.trim()).replaceAll("_");
        while (cleaned.startsWith("_") || cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        if (cleaned.isEmpty()) {
            cleaned = "unknown";
        }
        if (cleaned.length() > 200) {
            cleaned = cleaned.substring(0, 200);
        }
        return cleaned.startsWith("job:") ? cleaned : "job:" + cleaned;
    }

    public static boolean isSessionCookieName(String name) {
        if (name == null) {
            return false;
        }
        String low = name.trim().toLowerCase(Locale.ROOT);
        return !low.isEmpty() && (SESSION_COOKIE_NAMES.contains(low) || low.contains("session"));
    }

    public static boolean hasSessionCookieInHeader(String rawCookieHeader) {
        if (rawCookieHeader == null || rawCookieHeader.isEmpty()) {
            return false;
        }
        for (String part : rawCookieHeader.split(";")) {
            int eq = part.indexOf('=');
            if (eq > 0 && eq < part.length() - 1) {
                String name = part.substring(0, eq).trim();
                String val = part.substring(eq + 1).trim();
                if (!val.isEmpty() && isSessionCookieName(name)) {
                    return true;
                }
            }
        }
        return false;
    }

    static String normalizeMethod(String method) {
        if (method == null) {
            return "";
        }
        String up = method.trim().toUpperCase(Locale.ROOT);
        return HTTP_METHODS.contains(up) ? up : "";
    }

    static String normalizeAuth(String auth) {
        if ("authenticated".equals(auth) || "anonymous".equals(auth)) {
            return auth;
        }
        return "unknown";
    }
}
