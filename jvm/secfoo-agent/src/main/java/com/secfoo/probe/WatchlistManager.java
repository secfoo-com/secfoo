package com.secfoo.probe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Loads and reloads #52 watchlists in Maven notation (`pkg.Class#method`).
 * Supports Java, Kotlin, and Scala class/method names including inner classes ($),
 * constructors (<init>), and optional JVM descriptors.
 */
public final class WatchlistManager {
    private static final Pattern MAVEN_SYMBOL =
            Pattern.compile("^([A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*)#([A-Za-z_$<][\\w$>]*)(\\(.*\\))?$");

    public static final class WatchedSymbol {
        public final int id;
        public final String symbol;
        public final String classInternalName;
        public final String methodName;
        public final String methodDescriptor; // optional
        public final List<String> fingerprints;

        WatchedSymbol(
                int id,
                String symbol,
                String classInternalName,
                String methodName,
                String methodDescriptor,
                List<String> fingerprints) {
            this.id = id;
            this.symbol = symbol;
            this.classInternalName = classInternalName;
            this.methodName = methodName;
            this.methodDescriptor = methodDescriptor;
            this.fingerprints = Collections.unmodifiableList(fingerprints);
        }
    }

    public static final class Snapshot {
        public final List<WatchedSymbol> byId;
        public final Map<String, Map<String, List<WatchedSymbol>>> byClassAndMethod;

        Snapshot(List<WatchedSymbol> byId, Map<String, Map<String, List<WatchedSymbol>>> byClassAndMethod) {
            this.byId = Collections.unmodifiableList(byId);
            this.byClassAndMethod = Collections.unmodifiableMap(byClassAndMethod);
        }

        public boolean isWatchedClass(String internalName) {
            return byClassAndMethod.containsKey(internalName);
        }

        public List<WatchedSymbol> matchMethod(String internalName, String methodName, String descriptor) {
            Map<String, List<WatchedSymbol>> methods = byClassAndMethod.get(internalName);
            if (methods == null) {
                return Collections.emptyList();
            }
            List<WatchedSymbol> candidates = methods.get(methodName);
            if (candidates == null || candidates.isEmpty()) {
                return Collections.emptyList();
            }
            List<WatchedSymbol> matched = new ArrayList<WatchedSymbol>(candidates.size());
            for (WatchedSymbol sym : candidates) {
                if (sym.methodDescriptor == null || sym.methodDescriptor.equals(descriptor)) {
                    matched.add(sym);
                }
            }
            return matched;
        }
    }

    private final Path watchlistPath;
    private final long recheckMs;
    private volatile long lastMtime = Long.MIN_VALUE;
    private volatile long lastCheckedMs = 0L;
    private volatile Snapshot snapshot = new Snapshot(
            Collections.<WatchedSymbol>emptyList(),
            Collections.<String, Map<String, List<WatchedSymbol>>>emptyMap());

    // Preserve assigned symbol IDs across hot reloads so active LongAdders stay valid.
    private final Map<String, Integer> symbolIds = new HashMap<String, Integer>();
    private final List<WatchedSymbol> idTable = new ArrayList<WatchedSymbol>();

    public WatchlistManager(String path) {
        this(path, ProbeConfig.WATCHLIST_RECHECK_MS);
    }

    public WatchlistManager(String path, long recheckMs) {
        this.watchlistPath = (path != null && !path.trim().isEmpty()) ? Paths.get(path.trim()) : null;
        this.recheckMs = Math.max(50L, recheckMs);
    }

    public Snapshot current() {
        return snapshot;
    }

    public WatchedSymbol byId(int id) {
        Snapshot s = snapshot;
        return (id >= 0 && id < s.byId.size()) ? s.byId.get(id) : null;
    }

    /**
     * Reloads the watchlist if its mtime changed (checked at most every 30s unless forced).
     * Returns newly added internal class names that may require Instrumentation.retransformClasses.
     */
    public synchronized Set<String> reloadIfNeeded(boolean force) {
        if (watchlistPath == null) {
            return Collections.emptySet();
        }
        long now = System.currentTimeMillis();
        if (!force && (now - lastCheckedMs) < recheckMs) {
            return Collections.emptySet();
        }
        lastCheckedMs = now;
        try {
            if (!Files.isRegularFile(watchlistPath)) {
                return Collections.emptySet();
            }
            long mtime = Files.getLastModifiedTime(watchlistPath).toMillis();
            if (!force && mtime == lastMtime) {
                return Collections.emptySet();
            }
            String content = new String(Files.readAllBytes(watchlistPath), StandardCharsets.UTF_8);
            Snapshot next = parseWatchlist(content);
            Set<String> prevClasses = snapshot.byClassAndMethod.keySet();
            Set<String> added = new HashSet<String>();
            for (String cls : next.byClassAndMethod.keySet()) {
                if (!prevClasses.contains(cls)) {
                    added.add(cls);
                }
            }
            snapshot = next;
            lastMtime = mtime;
            return added;
        } catch (IOException | RuntimeException ignored) {
            // Fail-open: malformed or missing watchlist never disrupts the app
            return Collections.emptySet();
        }
    }

    @SuppressWarnings("unchecked")
    private Snapshot parseWatchlist(String jsonText) {
        Map<String, Object> root = MiniJson.parseObject(jsonText);
        Object entriesObj = root.get("entries");
        if (!(entriesObj instanceof List)) {
            return snapshot;
        }
        Map<String, Set<String>> symbolToFingerprints = new HashMap<String, Set<String>>();
        for (Object itemObj : (List<Object>) entriesObj) {
            if (!(itemObj instanceof Map)) {
                continue;
            }
            Map<String, Object> entry = (Map<String, Object>) itemObj;
            String ecosystem = asString(entry.get("ecosystem"));
            if (ecosystem != null && !ecosystem.isEmpty() && !"Maven".equalsIgnoreCase(ecosystem)) {
                continue;
            }
            String fp = asString(entry.get("finding_fingerprint"));
            if (fp == null || fp.isEmpty()) {
                continue;
            }
            Object symbolsObj = entry.get("symbols");
            if (!(symbolsObj instanceof List)) {
                continue;
            }
            for (Object symObj : (List<Object>) symbolsObj) {
                String sym = asString(symObj);
                if (sym == null) {
                    continue;
                }
                Matcher m = MAVEN_SYMBOL.matcher(sym.trim());
                if (!m.matches()) {
                    continue;
                }
                Set<String> fps = symbolToFingerprints.get(sym.trim());
                if (fps == null) {
                    fps = new HashSet<String>();
                    symbolToFingerprints.put(sym.trim(), fps);
                }
                fps.add(fp);
            }
        }

        Map<String, Map<String, List<WatchedSymbol>>> byClass =
                new HashMap<String, Map<String, List<WatchedSymbol>>>();
        for (Map.Entry<String, Set<String>> e : symbolToFingerprints.entrySet()) {
            String sym = e.getKey();
            Matcher m = MAVEN_SYMBOL.matcher(sym);
            if (!m.matches()) {
                continue;
            }
            String internalClass = m.group(1).replace('.', '/');
            String methodName = m.group(2);
            String desc = m.group(3);
            List<String> fps = new ArrayList<String>(e.getValue());
            Collections.sort(fps);

            Integer idObj = symbolIds.get(sym);
            int id;
            WatchedSymbol ws;
            if (idObj == null) {
                id = idTable.size();
                ws = new WatchedSymbol(id, sym, internalClass, methodName, desc, fps);
                symbolIds.put(sym, id);
                idTable.add(ws);
            } else {
                id = idObj.intValue();
                ws = new WatchedSymbol(id, sym, internalClass, methodName, desc, fps);
                idTable.set(id, ws);
            }

            Map<String, List<WatchedSymbol>> methods = byClass.get(internalClass);
            if (methods == null) {
                methods = new HashMap<String, List<WatchedSymbol>>();
                byClass.put(internalClass, methods);
            }
            List<WatchedSymbol> list = methods.get(methodName);
            if (list == null) {
                list = new ArrayList<WatchedSymbol>(1);
                methods.put(methodName, list);
            }
            list.add(ws);
        }
        return new Snapshot(new ArrayList<WatchedSymbol>(idTable), byClass);
    }

    private static String asString(Object obj) {
        return obj instanceof String ? (String) obj : null;
    }
}
