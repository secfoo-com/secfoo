package com.secfoo.probe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

/**
 * #73 protocol transport client for the JVM probe.
 * Supports tcp:// (loopback only), unix://, npipe://, file://, https:// (direct mode),
 * and SECFOO_EVENTS_OUT fallback. Never throws into caller code.
 */
public abstract class Transport {
    public static final int PROTOCOL_VERSION = 1;
    public static final int SOCKET_TIMEOUT_MS = 1000;
    public static final int DIRECT_TIMEOUT_MS = 200;
    public static final int MAX_LINE_BYTES = 64 * 1024;

    public interface ControlListener {
        void onWelcome(double flushIntervalSeconds);
        void onSlow(int sampleEvery);
    }

    public abstract boolean send(List<Map<String, Object>> events, ControlListener listener);

    public abstract void close();

    public static Transport fromConfig(ProbeConfig config) {
        String addr = config.sensorAddr;
        if (addr == null || addr.isEmpty()) {
            if (config.eventsOut != null && !config.eventsOut.isEmpty()) {
                return new FileTransport(config.eventsOut);
            }
            String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
            if (os.contains("win")) {
                addr = "npipe:////./pipe/secfoo-sensor";
            } else {
                addr = "unix:///var/run/secfoo/sensor.sock";
            }
        }
        if (addr.startsWith("tcp://")) {
            return TcpTransport.parse(addr, config.sensorKey);
        }
        if (addr.startsWith("unix://")) {
            return new UnixTransport(addr.substring("unix://".length()), config.sensorKey);
        }
        if (addr.startsWith("npipe://")) {
            return new NamedPipeTransport(addr.substring("npipe://".length()));
        }
        if (addr.startsWith("file://")) {
            return new FileTransport(addr.substring("file://".length()));
        }
        if (addr.startsWith("https://")) {
            return new DirectHttpsTransport(addr, config);
        }
        throw new IllegalArgumentException("Unsupported SECFOO_SENSOR_ADDR scheme: " + addr);
    }

    public static Map<String, Object> buildHello() {
        Map<String, Object> hello = new LinkedHashMap<String, Object>();
        hello.put("type", "hello");
        hello.put("protocol", PROTOCOL_VERSION);
        hello.put("runtime", "jvm");
        hello.put("runtime_version", System.getProperty("java.version", "unknown"));
        hello.put("probe_version", ProbeConfig.PROBE_VERSION);
        hello.put("pid", currentPid());
        hello.put("host", resolveHostname());
        return hello;
    }

    static byte[] encodeLines(List<Map<String, Object>> messages) {
        StringBuilder sb = new StringBuilder(messages.size() * 192);
        for (Map<String, Object> msg : messages) {
            String line = MiniJson.stringify(msg);
            if (line.getBytes(StandardCharsets.UTF_8).length >= MAX_LINE_BYTES) {
                continue;
            }
            sb.append(line).append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    static long currentPid() {
        String jvmName = ManagementFactory.getRuntimeMXBean().getName();
        int at = jvmName.indexOf('@');
        if (at > 0) {
            try {
                long pid = Long.parseLong(jvmName.substring(0, at));
                if (pid > 0) {
                    return pid;
                }
            } catch (NumberFormatException ignored) {
                // fall back
            }
        }
        return 1L;
    }

    static String resolveHostname() {
        String envHost = System.getenv("HOSTNAME");
        if (envHost != null && !envHost.trim().isEmpty()) {
            return envHost.trim();
        }
        try {
            String host = InetAddress.getLocalHost().getHostName();
            if (host != null && !host.trim().isEmpty()) {
                return host.trim();
            }
        } catch (Exception ignored) {
            // fall back
        }
        return "localhost";
    }

    static void dispatchControlLine(String line, ControlListener listener) {
        if (listener == null || line == null || line.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> msg = MiniJson.parseObject(line.trim());
            Object type = msg.get("type");
            if ("welcome".equals(type)) {
                Object interval = msg.get("flush_interval");
                if (interval instanceof Number) {
                    listener.onWelcome(ProbeConfig.clampFlushSeconds(((Number) interval).doubleValue()));
                }
            } else if ("slow".equals(type)) {
                Object factor = msg.get("sample_every");
                if (factor instanceof Number) {
                    int n = ((Number) factor).intValue();
                    if (n >= 1) {
                        listener.onSlow(n);
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // ignore malformed control line
        }
    }

    // ---------- file:// and SECFOO_EVENTS_OUT ----------

    public static final class FileTransport extends Transport {
        private final Path path;

        public FileTransport(String rawPath) {
            String expanded = rawPath.replace("{pid}", String.valueOf(currentPid()));
            if (expanded.startsWith("/") && expanded.length() > 2 && expanded.charAt(2) == ':'
                    && System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
                // Strip leading slash from file:///C:/... on Windows
                expanded = expanded.substring(1);
            }
            this.path = Paths.get(expanded);
        }

        @Override
        public synchronized boolean send(List<Map<String, Object>> events, ControlListener listener) {
            if (events.isEmpty()) {
                return true;
            }
            try {
                Path parent = path.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                byte[] bytes = encodeLines(events);
                Files.write(path, bytes, StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE);
                return true;
            } catch (IOException e) {
                return false;
            }
        }

        @Override
        public void close() {}
    }

    // ---------- tcp:// (loopback only) ----------

    public static final class TcpTransport extends Transport {
        private final String host;
        private final int port;
        private final String sensorKey;
        private Socket socket;
        private OutputStream out;
        private InputStream in;
        private final ByteArrayOutputStream readBuf = new ByteArrayOutputStream();

        TcpTransport(String host, int port, String sensorKey) {
            this.host = host;
            this.port = port;
            this.sensorKey = sensorKey;
        }

        static TcpTransport parse(String addr, String sensorKey) {
            URI uri = URI.create(addr);
            String host = uri.getHost();
            int port = uri.getPort();
            if (host == null || host.isEmpty() || port <= 0 || port > 65535) {
                throw new IllegalArgumentException("Invalid tcp:// address: " + addr);
            }
            try {
                InetAddress resolved = InetAddress.getByName(host);
                if (!resolved.isLoopbackAddress()) {
                    throw new IllegalArgumentException(
                            "SECFOO_SENSOR_ADDR tcp:// must target a loopback address, got: " + host);
                }
            } catch (IOException e) {
                throw new IllegalArgumentException("Cannot resolve tcp:// loopback host: " + host, e);
            }
            return new TcpTransport(host, port, sensorKey);
        }

        @Override
        public synchronized boolean send(List<Map<String, Object>> events, ControlListener listener) {
            try {
                boolean fresh = false;
                if (socket == null || socket.isClosed()) {
                    connect();
                    fresh = true;
                }
                if (fresh) {
                    out.write(encodeLines(java.util.Collections.singletonList(buildHello())));
                    if (sensorKey != null && !sensorKey.isEmpty()) {
                        Map<String, Object> auth = new LinkedHashMap<String, Object>();
                        auth.put("type", "auth");
                        auth.put("key", sensorKey);
                        out.write(encodeLines(java.util.Collections.singletonList(auth)));
                    }
                    out.flush();
                }
                if (!events.isEmpty()) {
                    out.write(encodeLines(events));
                    out.flush();
                }
                drainControlLines(listener, fresh ? 100 : 0);
                return true;
            } catch (IOException e) {
                close();
                return false;
            }
        }

        private void connect() throws IOException {
            Socket s = new Socket();
            s.connect(new InetSocketAddress(host, port), SOCKET_TIMEOUT_MS);
            s.setSoTimeout(SOCKET_TIMEOUT_MS);
            s.setTcpNoDelay(true);
            this.socket = s;
            this.out = s.getOutputStream();
            this.in = s.getInputStream();
            this.readBuf.reset();
        }

        private void drainControlLines(ControlListener listener, int briefWaitMs) throws IOException {
            if (in == null) {
                return;
            }
            if (briefWaitMs > 0 && in.available() == 0) {
                long deadline = System.currentTimeMillis() + briefWaitMs;
                while (in.available() == 0 && System.currentTimeMillis() < deadline) {
                    try {
                        Thread.sleep(10L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            while (in.available() > 0) {
                int avail = Math.min(in.available(), 4096);
                byte[] chunk = new byte[avail];
                int n = in.read(chunk);
                if (n <= 0) {
                    break;
                }
                for (int i = 0; i < n; i++) {
                    byte b = chunk[i];
                    if (b == '\n') {
                        String line = new String(readBuf.toByteArray(), StandardCharsets.UTF_8);
                        readBuf.reset();
                        dispatchControlLine(line, listener);
                    } else if (readBuf.size() < MAX_LINE_BYTES) {
                        readBuf.write(b);
                    }
                }
            }
        }

        @Override
        public synchronized void close() {
            if (socket != null) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // ignore
                }
                socket = null;
                out = null;
                in = null;
            }
        }
    }

    // ---------- unix:// (Java 16+ UnixDomainSocketAddress via reflection for Java 8 bytecode) ----------

    public static final class UnixTransport extends Transport {
        private final String socketPath;
        private final String sensorKey;
        private SocketChannel channel;

        public UnixTransport(String socketPath, String sensorKey) {
            this.socketPath = socketPath;
            this.sensorKey = sensorKey;
        }

        @Override
        public synchronized boolean send(List<Map<String, Object>> events, ControlListener listener) {
            try {
                boolean fresh = false;
                if (channel == null || !channel.isOpen()) {
                    openChannel();
                    fresh = true;
                }
                if (fresh) {
                    writeAll(encodeLines(java.util.Collections.singletonList(buildHello())));
                    if (sensorKey != null && !sensorKey.isEmpty()) {
                        Map<String, Object> auth = new LinkedHashMap<String, Object>();
                        auth.put("type", "auth");
                        auth.put("key", sensorKey);
                        writeAll(encodeLines(java.util.Collections.singletonList(auth)));
                    }
                }
                if (!events.isEmpty()) {
                    writeAll(encodeLines(events));
                }
                return true;
            } catch (Throwable e) {
                close();
                return false;
            }
        }

        private void openChannel() throws Exception {
            Class<?> addrClass = Class.forName("java.net.UnixDomainSocketAddress");
            Method ofMethod = addrClass.getMethod("of", String.class);
            SocketAddress addr = (SocketAddress) ofMethod.invoke(null, socketPath);
            SocketChannel ch = SocketChannel.open(addr);
            ch.configureBlocking(true);
            this.channel = ch;
        }

        private void writeAll(byte[] data) throws IOException {
            ByteBuffer buf = ByteBuffer.wrap(data);
            while (buf.hasRemaining()) {
                channel.write(buf);
            }
        }

        @Override
        public synchronized void close() {
            if (channel != null) {
                try {
                    channel.close();
                } catch (IOException ignored) {
                    // ignore
                }
                channel = null;
            }
        }
    }

    // ---------- npipe:// (Windows named pipe) ----------

    public static final class NamedPipeTransport extends Transport {
        private final String pipePath;
        private RandomAccessFile pipe;

        public NamedPipeTransport(String rawPath) {
            this.pipePath = rawPath.replace('/', '\\');
        }

        @Override
        public synchronized boolean send(List<Map<String, Object>> events, ControlListener listener) {
            try {
                boolean fresh = false;
                if (pipe == null) {
                    pipe = new RandomAccessFile(pipePath, "rw");
                    fresh = true;
                }
                if (fresh) {
                    pipe.write(encodeLines(java.util.Collections.singletonList(buildHello())));
                }
                if (!events.isEmpty()) {
                    pipe.write(encodeLines(events));
                }
                return true;
            } catch (IOException e) {
                close();
                return false;
            }
        }

        @Override
        public synchronized void close() {
            if (pipe != null) {
                try {
                    pipe.close();
                } catch (IOException ignored) {
                    // ignore
                }
                pipe = null;
            }
        }
    }

    // ---------- https:// (direct mode, gzipped NDJSON, hard 200ms timeout) ----------

    public static final class DirectHttpsTransport extends Transport {
        private final String endpointUrl;
        private final String apiKey;

        public DirectHttpsTransport(String baseUrl, ProbeConfig config) {
            String trimmed = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
            this.endpointUrl = trimmed + "/api/runtime/v1/events"
                    + "?project=" + urlEncode(config.project)
                    + "&app=" + urlEncode(config.app)
                    + "&env=" + urlEncode(config.env);
            this.apiKey = config.apiKey;
        }

        @Override
        public boolean send(List<Map<String, Object>> events, ControlListener listener) {
            if (events.isEmpty() || apiKey == null || apiKey.isEmpty()) {
                return false;
            }
            HttpURLConnection conn = null;
            try {
                byte[] plain = encodeLines(events);
                ByteArrayOutputStream gzOut = new ByteArrayOutputStream(plain.length);
                GZIPOutputStream gz = new GZIPOutputStream(gzOut);
                try {
                    gz.write(plain);
                } finally {
                    gz.close();
                }
                byte[] body = gzOut.toByteArray();

                conn = (HttpURLConnection) new URL(endpointUrl).openConnection();
                conn.setRequestMethod("POST");
                conn.setConnectTimeout(DIRECT_TIMEOUT_MS);
                conn.setReadTimeout(DIRECT_TIMEOUT_MS);
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/x-ndjson");
                conn.setRequestProperty("Content-Encoding", "gzip");
                conn.setRequestProperty("Authorization", "Bearer " + apiKey);
                OutputStream os = conn.getOutputStream();
                try {
                    os.write(body);
                } finally {
                    os.close();
                }
                int code = conn.getResponseCode();
                return code >= 200 && code < 300;
            } catch (IOException e) {
                return false;
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }

        @Override
        public void close() {}

        private static String urlEncode(String val) {
            if (val == null) {
                return "";
            }
            try {
                return URLEncoder.encode(val, "UTF-8");
            } catch (IOException e) {
                return "";
            }
        }
    }
}
