package com.secfoo.probe;

import java.lang.instrument.Instrumentation;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;

/**
 * Runtime state, lock-free hit aggregation, first-hit stack sampling,
 * inventory buffering, and background daemon flusher (#73/#74).
 */
public final class ProbeRuntime implements Transport.ControlListener {
    public static final int MAX_STACK_FRAMES = 10;
    public static final int MAX_PENDING_LOADS = 2048;
    public static final long SHUTDOWN_DRAIN_MS = 200L;
    private static final int FAST_TABLE_CAPACITY = 4096;

    private static volatile ProbeRuntime activeInstance;

    private final ProbeConfig config;
    private final Instrumentation instrumentation;
    private final WatchlistManager watchlist;
    private final InventoryExtractor inventory = new InventoryExtractor();
    private final Transport transport;

    private final String sessionId = UUID.randomUUID().toString();
    private static String utcNowIso() {
        return DateTimeFormatter.ISO_INSTANT.format(Instant.now().truncatedTo(ChronoUnit.MICROS));
    }

    private final String startedAt = utcNowIso();

    private final AtomicBoolean active = new AtomicBoolean(false);
    private final AtomicBoolean broken = new AtomicBoolean(false);
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final Object flushLock = new Object();

    private volatile double flushSeconds;
    private volatile int sampleEvery = 1;
    private final AtomicInteger sampleCounter = new AtomicInteger(0);
    private final LongAdder droppedBatches = new LongAdder();

    // Ultra-fast unattributed path (no active request context): zero allocation, zero Map lookup
    private final LongAdder[] fastCounts = new LongAdder[FAST_TABLE_CAPACITY];
    private final AtomicBoolean[] fastStackCaptured = new AtomicBoolean[FAST_TABLE_CAPACITY];
    private final String[] fastFirstSeen = new String[FAST_TABLE_CAPACITY];
    private final String[] fastLastSeen = new String[FAST_TABLE_CAPACITY];
    private final String[] fastEntryFrame = new String[FAST_TABLE_CAPACITY];
    private final List<String>[] fastStackSample = createStackArray(FAST_TABLE_CAPACITY);

    // Attributed / overflow hits keyed by (symbolId, route, auth)
    private final ConcurrentHashMap<HitKey, HitStats> attributedHits = new ConcurrentHashMap<HitKey, HitStats>();
    private final ConcurrentHashMap<String, LongAdder> routesSeen = new ConcurrentHashMap<String, LongAdder>();
    private final ConcurrentLinkedQueue<InventoryExtractor.PackageInfo> pendingLoads =
            new ConcurrentLinkedQueue<InventoryExtractor.PackageInfo>();
    private final AtomicInteger pendingLoadCount = new AtomicInteger(0);
    private final List<InventoryExtractor.PackageInfo> recordedLoads =
            Collections.synchronizedList(new ArrayList<InventoryExtractor.PackageInfo>());

    private Thread flushThread;

    @SuppressWarnings("unchecked")
    private static List<String>[] createStackArray(int size) {
        return (List<String>[]) new List[size];
    }

    static final class HitKey {
        final int symbolId;
        final String route;
        final String auth;

        HitKey(int symbolId, String route, String auth) {
            this.symbolId = symbolId;
            this.route = route;
            this.auth = auth;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof HitKey)) {
                return false;
            }
            HitKey other = (HitKey) o;
            return symbolId == other.symbolId && route.equals(other.route) && auth.equals(other.auth);
        }

        @Override
        public int hashCode() {
            int h = symbolId;
            h = 31 * h + route.hashCode();
            h = 31 * h + auth.hashCode();
            return h;
        }
    }

    static final class HitStats {
        final LongAdder count = new LongAdder();
        final AtomicBoolean stackCaptured = new AtomicBoolean(false);
        volatile String firstSeen;
        volatile String lastSeen;
        volatile String entryFrame;
        volatile List<String> stackSample;
    }

    public ProbeRuntime(ProbeConfig config, Instrumentation instrumentation, WatchlistManager watchlist, Transport transport) {
        this.config = config;
        this.instrumentation = instrumentation;
        this.watchlist = watchlist;
        this.transport = transport;
        this.flushSeconds = config.flushSeconds;
        for (int i = 0; i < FAST_TABLE_CAPACITY; i++) {
            fastCounts[i] = new LongAdder();
            fastStackCaptured[i] = new AtomicBoolean(false);
        }
    }

    public static ProbeRuntime current() {
        return activeInstance;
    }

    public void start() {
        try {
            activeInstance = this;
            watchlist.reloadIfNeeded(true);
            active.set(true);
            retransformClassesByName(watchlist.current().byClassAndMethod.keySet());
            flushThread = new Thread(new Runnable() {
                @Override
                public void run() {
                    runFlushLoop();
                }
            }, "secfoo-probe-flush");
            flushThread.setDaemon(true);
            flushThread.start();
            Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
                @Override
                public void run() {
                    stop();
                }
            }, "secfoo-probe-shutdown"));
        } catch (Throwable t) {
            disable(t);
        }
    }

    public void stop() {
        if (!stopped.compareAndSet(false, true)) {
            return;
        }
        active.set(false);
        if (flushThread != null) {
            flushThread.interrupt();
            try {
                flushThread.join(SHUTDOWN_DRAIN_MS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
        try {
            if (!broken.get()) {
                synchronized (flushLock) {
                    flushNow(true);
                }
            }
        } catch (Throwable ignored) {
            // fail-open on shutdown
        } finally {
            try {
                transport.close();
            } catch (Throwable ignored) {
                // ignore
            }
            if (activeInstance == this) {
                activeInstance = null;
            }
        }
    }

    /**
     * Bytecode entry hook invoked at the start of every watched method.
     * Must NEVER throw into application code.
     */
    public static void recordHit(int symbolId) {
        ProbeRuntime rt = activeInstance;
        if (rt == null || !rt.active.get() || rt.broken.get()) {
            return;
        }
        try {
            rt.onHit(symbolId);
        } catch (Throwable t) {
            rt.disable(t);
        }
    }

    public static void recordRoute(String route) {
        ProbeRuntime rt = activeInstance;
        if (rt == null || !rt.active.get() || rt.broken.get() || route == null) {
            return;
        }
        if ("unknown".equals(route) || "startup".equals(route) || route.startsWith("job:")) {
            return;
        }
        try {
            LongAdder counter = rt.routesSeen.get(route);
            if (counter == null) {
                if (rt.routesSeen.size() >= 1024) {
                    return; // bounded memory (#73 §5)
                }
                LongAdder fresh = new LongAdder();
                LongAdder prev = rt.routesSeen.putIfAbsent(route, fresh);
                counter = prev != null ? prev : fresh;
            }
            counter.increment();
        } catch (Throwable t) {
            rt.disable(t);
        }
    }

    public void recordCodeSource(java.security.ProtectionDomain pd, String classInternalName) {
        if (!active.get() || broken.get()) {
            return;
        }
        try {
            List<InventoryExtractor.PackageInfo> pkgs = inventory.inspectProtectionDomain(pd, classInternalName);
            for (InventoryExtractor.PackageInfo pkg : pkgs) {
                if (pendingLoadCount.incrementAndGet() <= MAX_PENDING_LOADS) {
                    pendingLoads.add(pkg);
                } else {
                    pendingLoadCount.decrementAndGet();
                    break;
                }
            }
        } catch (Throwable ignored) {
            // fail-open
        }
    }

    void onHit(int symbolId) {
        int factor = sampleEvery;
        if (factor > 1) {
            int seq = sampleCounter.incrementAndGet();
            if ((seq % factor) != 0) {
                return;
            }
        }

        RouteContext.Frame frame = RouteContext.peek();
        if (frame == null && symbolId >= 0 && symbolId < FAST_TABLE_CAPACITY) {
            fastCounts[symbolId].increment();
            if (fastStackCaptured[symbolId].compareAndSet(false, true)) {
                String now = utcNowIso();
                fastFirstSeen[symbolId] = now;
                fastLastSeen[symbolId] = now;
                StackSample sample = captureStackSample(watchlist.byId(symbolId));
                fastEntryFrame[symbolId] = sample.entryFrame;
                fastStackSample[symbolId] = sample.frames;
            } else {
                fastLastSeen[symbolId] = utcNowIso();
            }
            return;
        }

        RouteContext.Snapshot snap = RouteContext.currentSnapshot();
        HitKey key = new HitKey(symbolId, snap.route, snap.auth);
        HitStats stats = attributedHits.get(key);
        if (stats == null) {
            if (attributedHits.size() >= 8192) {
                return; // bounded memory
            }
            HitStats fresh = new HitStats();
            HitStats prev = attributedHits.putIfAbsent(key, fresh);
            stats = prev != null ? prev : fresh;
        }
        stats.count.increment();
        String now = utcNowIso();
        if (stats.stackCaptured.compareAndSet(false, true)) {
            stats.firstSeen = now;
            stats.lastSeen = now;
            StackSample sample = captureStackSample(watchlist.byId(symbolId));
            stats.entryFrame = sample.entryFrame;
            stats.stackSample = sample.frames;
        } else {
            stats.lastSeen = now;
        }
    }

    private void runFlushLoop() {
        while (active.get() && !broken.get()) {
            long sleepMs = Math.max(50L, (long) (flushSeconds * 1000.0));
            try {
                Thread.sleep(sleepMs);
            } catch (InterruptedException ie) {
                if (!active.get()) {
                    break;
                }
            }
            if (!active.get() || broken.get()) {
                break;
            }
            try {
                checkWatchlistReload();
                synchronized (flushLock) {
                    flushNow(false);
                }
            } catch (Throwable t) {
                disable(t);
                break;
            }
        }
    }

    private void checkWatchlistReload() {
        Set<String> addedClasses = watchlist.reloadIfNeeded(false);
        retransformClassesByName(addedClasses);
    }

    private void retransformClassesByName(Set<String> internalNames) {
        if (internalNames == null || internalNames.isEmpty() || instrumentation == null || !instrumentation.isRetransformClassesSupported()) {
            return;
        }
        List<Class<?>> toRetransform = new ArrayList<Class<?>>();
        for (Class<?> loaded : instrumentation.getAllLoadedClasses()) {
            if (loaded == null || !instrumentation.isModifiableClass(loaded)) {
                continue;
            }
            String internal = loaded.getName().replace('.', '/');
            if (internalNames.contains(internal)) {
                toRetransform.add(loaded);
            }
        }
        if (!toRetransform.isEmpty()) {
            try {
                instrumentation.retransformClasses(toRetransform.toArray(new Class<?>[0]));
            } catch (Throwable ignored) {
                // fail-open
            }
        }
    }

    public boolean flushNow(boolean ended) {
        drainPendingLoads();
        List<Map<String, Object>> batch = buildEvents(ended);
        if (batch.isEmpty()) {
            return true;
        }
        boolean ok = transport.send(batch, this);
        if (!ok) {
            droppedBatches.increment();
        }
        return ok;
    }

    private void drainPendingLoads() {
        InventoryExtractor.PackageInfo info;
        while ((info = pendingLoads.poll()) != null) {
            pendingLoadCount.decrementAndGet();
            recordedLoads.add(info);
        }
    }

    List<Map<String, Object>> buildEvents(boolean ended) {
        List<Map<String, Object>> events = new ArrayList<Map<String, Object>>();
        events.add(buildSessionEvent(ended));

        synchronized (recordedLoads) {
            String now = utcNowIso();
            for (InventoryExtractor.PackageInfo pkg : recordedLoads) {
                Map<String, Object> load = new LinkedHashMap<String, Object>();
                load.put("type", "load");
                load.put("session", sessionId);
                load.put("ecosystem", pkg.ecosystem);
                load.put("package", pkg.packageName);
                load.put("version", pkg.version);
                if (pkg.path != null && !pkg.path.isEmpty()) {
                    load.put("path", pkg.path);
                }
                if (pkg.shaded) {
                    load.put("shaded", Boolean.TRUE);
                }
                load.put("first_seen", now);
                events.add(load);
            }
        }

        WatchlistManager.Snapshot wl = watchlist.current();
        for (int i = 0; i < wl.byId.size() && i < FAST_TABLE_CAPACITY; i++) {
            long count = fastCounts[i].sum();
            if (count > 0) {
                WatchlistManager.WatchedSymbol sym = wl.byId.get(i);
                emitHitEvents(events, sym, "unknown", "unknown", count,
                        fastFirstSeen[i], fastLastSeen[i], fastEntryFrame[i], fastStackSample[i]);
            }
        }

        for (Map.Entry<HitKey, HitStats> entry : attributedHits.entrySet()) {
            long count = entry.getValue().count.sum();
            if (count <= 0) {
                continue;
            }
            HitKey key = entry.getKey();
            WatchlistManager.WatchedSymbol sym = watchlist.byId(key.symbolId);
            if (sym == null) {
                continue;
            }
            HitStats st = entry.getValue();
            emitHitEvents(events, sym, key.route, key.auth, count,
                    st.firstSeen, st.lastSeen, st.entryFrame, st.stackSample);
        }

        return events;
    }

    private void emitHitEvents(
            List<Map<String, Object>> events,
            WatchlistManager.WatchedSymbol sym,
            String route,
            String auth,
            long count,
            String firstSeen,
            String lastSeen,
            String entryFrame,
            List<String> stackSample) {
        for (String fp : sym.fingerprints) {
            Map<String, Object> hit = new LinkedHashMap<String, Object>();
            hit.put("type", "hit");
            hit.put("session", sessionId);
            hit.put("finding_fingerprint", fp);
            hit.put("symbol", sym.symbol);
            hit.put("route", route);
            hit.put("auth", auth);
            hit.put("count", count);
            if (firstSeen != null) {
                hit.put("first_seen", firstSeen);
            }
            if (lastSeen != null) {
                hit.put("last_seen", lastSeen);
            }
            if (entryFrame != null) {
                hit.put("entry_frame", entryFrame);
            }
            if (stackSample != null && !stackSample.isEmpty()) {
                hit.put("stack_sample", stackSample);
            }
            events.add(hit);
        }
    }

    private Map<String, Object> buildSessionEvent(boolean ended) {
        Map<String, Object> session = new LinkedHashMap<String, Object>();
        session.put("type", "session");
        session.put("id", sessionId);
        session.put("language", "jvm");
        session.put("runtime", System.getProperty("java.version", "unknown"));
        session.put("source", "sensor");
        if (config.app != null) {
            session.put("app", config.app);
        }
        if (config.env != null) {
            session.put("env", config.env);
        }
        session.put("instance", Transport.resolveHostname());
        session.put("sensor_version", ProbeConfig.PROBE_VERSION);
        session.put("started_at", startedAt);
        if (ended) {
            session.put("ended_at", utcNowIso());
        }
        if (!routesSeen.isEmpty()) {
            Map<String, Long> routesMap = new LinkedHashMap<String, Long>();
            for (Map.Entry<String, LongAdder> e : routesSeen.entrySet()) {
                long c = e.getValue().sum();
                if (c > 0) {
                    routesMap.put(e.getKey(), c);
                }
            }
            if (!routesMap.isEmpty()) {
                session.put("routes_seen", routesMap);
            }
        }
        return session;
    }

    @Override
    public void onWelcome(double flushIntervalSeconds) {
        this.flushSeconds = flushIntervalSeconds;
    }

    @Override
    public void onSlow(int sampleEvery) {
        this.sampleEvery = Math.max(1, sampleEvery);
    }

    public long getDroppedBatches() {
        return droppedBatches.sum();
    }

    private void disable(Throwable t) {
        if (broken.compareAndSet(false, true)) {
            active.set(false);
            System.err.println("[secfoo-jvm-probe] disabled (fail-open): " + t);
        }
    }

    private static final class StackSample {
        final String entryFrame;
        final List<String> frames;

        StackSample(String entryFrame, List<String> frames) {
            this.entryFrame = entryFrame;
            this.frames = frames;
        }
    }

    private static StackSample captureStackSample(WatchlistManager.WatchedSymbol sym) {
        StackTraceElement[] elements = Thread.currentThread().getStackTrace();
        List<String> frames = new ArrayList<String>(MAX_STACK_FRAMES);
        String watchedClassDot = sym != null ? sym.classInternalName.replace('/', '.') : "";
        String entryFrame = null;

        for (StackTraceElement el : elements) {
            String cls = el.getClassName();
            if (cls.startsWith("com.secfoo.probe.")
                    || cls.startsWith("java.lang.Thread")
                    || cls.startsWith("jdk.internal.")
                    || cls.startsWith("sun.reflect.")) {
                continue;
            }
            int line = el.getLineNumber();
            if (line <= 0) {
                continue;
            }
            String file = el.getFileName();
            if (file == null || file.trim().isEmpty() || file.indexOf(' ') >= 0) {
                file = cls.replace('.', '/') + ".java";
            }
            String frame = file + ":" + line;
            if (frames.size() < MAX_STACK_FRAMES) {
                frames.add(frame);
            }
            if (entryFrame == null && !cls.equals(watchedClassDot)) {
                entryFrame = frame;
            }
        }
        if (entryFrame == null && !frames.isEmpty()) {
            entryFrame = frames.get(0);
        }
        return new StackSample(entryFrame, frames);
    }
}
