package com.secfoo.probe;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ProbeCoreTest {

    @Test
    void ruleZeroInertWithoutSecfooSensor(@TempDir Path tmp) {
        ProbeConfig disabled = ProbeConfig.fromMap(Collections.<String, String>emptyMap(), null);
        assertFalse(disabled.enabled);

        ProbeConfig enabled = ProbeConfig.fromMap(
                Collections.singletonMap("SECFOO_SENSOR", "1"), null);
        assertTrue(enabled.enabled);
    }

    @Test
    void loopbackRequiredForTcpTransport() {
        ProbeConfig bad = ProbeConfig.fromMap(
                new java.util.HashMap<String, String>() {{
                    put("SECFOO_SENSOR", "1");
                    put("SECFOO_SENSOR_ADDR", "tcp://8.8.8.8:7461");
                }},
                null);
        assertThrows(IllegalArgumentException.class, () -> Transport.fromConfig(bad));

        ProbeConfig good = ProbeConfig.fromMap(
                new java.util.HashMap<String, String>() {{
                    put("SECFOO_SENSOR", "1");
                    put("SECFOO_SENSOR_ADDR", "tcp://127.0.0.1:7461");
                }},
                null);
        assertTrue(Transport.fromConfig(good) instanceof Transport.TcpTransport);
    }

    @Test
    void routeSanitizationAndPrivacy() {
        assertEquals("GET /users/{id}", RouteContext.sanitizeRouteTemplate("get", "/users/{id}"));
        assertEquals("POST /users/{id}", RouteContext.sanitizeRouteTemplate("POST", "/users/<int:id>/"));
        assertEquals("GET /items/{itemId}", RouteContext.sanitizeRouteTemplate("GET", "/items/:itemId"));
        assertEquals("unknown", RouteContext.sanitizeRouteTemplate("GET", "/users/8675309?token=secret"));
        assertEquals("unknown", RouteContext.sanitizeRouteTemplate("GET", "https://evil.example/users/1"));
        assertEquals("unknown", RouteContext.sanitizeRouteTemplate("GET", "/users/1#frag"));
        assertEquals("unknown", RouteContext.sanitizeRouteTemplate("GET", "/a b"));

        assertTrue(RouteContext.hasSessionCookieInHeader("theme=dark; JSESSIONID=xyz123"));
        assertFalse(RouteContext.hasSessionCookieInHeader("theme=dark; lang=en"));
    }

    @Test
    void watchlistParsesMavenNotationAndHotReloads(@TempDir Path tmp) throws IOException {
        Path wlPath = tmp.resolve("watchlist.json");
        String json = "{\"version\":1,\"generated_at\":\"2026-12-03T00:00:00Z\",\"entries\":["
                + "{\"finding_fingerprint\":\"fp-log4j\",\"ecosystem\":\"Maven\","
                + "\"package\":\"org.apache.logging.log4j:log4j-core\",\"version\":\"2.14.1\","
                + "\"granularity\":\"symbol\",\"symbols\":[\"org.apache.logging.log4j.core.lookup.JndiLookup#lookup\"]}"
                + "]}";
        java.nio.file.Files.write(wlPath, json.getBytes(StandardCharsets.UTF_8));

        WatchlistManager manager = new WatchlistManager(wlPath.toString());
        java.util.Set<String> initial = manager.reloadIfNeeded(true);
        assertTrue(initial.contains("org/apache/logging/log4j/core/lookup/JndiLookup"));

        WatchlistManager.Snapshot snap = manager.current();
        assertTrue(snap.isWatchedClass("org/apache/logging/log4j/core/lookup/JndiLookup"));
        List<WatchlistManager.WatchedSymbol> matched = snap.matchMethod(
                "org/apache/logging/log4j/core/lookup/JndiLookup", "lookup", "(Ljava/lang/String;)Ljava/lang/String;");
        assertEquals(1, matched.size());
        assertEquals("fp-log4j", matched.get(0).fingerprints.get(0));
    }

    @Test
    void inventoryExtractsRegularBootInfWebInfAndShadedJars(@TempDir Path tmp) throws IOException {
        // 1. Standard Maven JAR
        File regularJar = tmp.resolve("log4j-core-2.14.1.jar").toFile();
        writeMavenJar(regularJar, "org.apache.logging.log4j", "log4j-core", "2.14.1");
        List<InventoryExtractor.PackageInfo> reg = InventoryExtractor.inspectLocation(
                regularJar.toURI().toURL(), "org/apache/logging/log4j/core/lookup/JndiLookup");
        assertEquals(1, reg.size());
        assertEquals("org.apache.logging.log4j:log4j-core", reg.get(0).packageName);
        assertEquals("2.14.1", reg.get(0).version);
        assertFalse(reg.get(0).shaded);

        // 2. Shaded/relocated class inside JAR
        List<InventoryExtractor.PackageInfo> shaded = InventoryExtractor.inspectLocation(
                regularJar.toURI().toURL(), "com/example/shaded/org/apache/logging/log4j/JndiLookup");
        assertEquals(1, shaded.size());
        assertTrue(shaded.get(0).shaded);
        assertTrue(shaded.get(0).path.contains("[shaded]"));

        // 3. Spring Boot fat JAR with BOOT-INF/lib/*.jar
        byte[] nestedBytes = buildMavenJarBytes("com.fasterxml.jackson.core", "jackson-databind", "2.13.0");
        File bootJar = tmp.resolve("app.jar").toFile();
        try (JarOutputStream jos = new JarOutputStream(new FileOutputStream(bootJar))) {
            JarEntry entry = new JarEntry("BOOT-INF/lib/jackson-databind-2.13.0.jar");
            jos.putNextEntry(entry);
            jos.write(nestedBytes);
            jos.closeEntry();
        }
        URL bootUrl = new URL("jar:" + bootJar.toURI().toURL() + "!/BOOT-INF/lib/jackson-databind-2.13.0.jar!/");
        List<InventoryExtractor.PackageInfo> bootPkgs = InventoryExtractor.inspectLocation(
                bootUrl, "com/fasterxml/jackson/databind/ObjectMapper");
        assertEquals(1, bootPkgs.size());
        assertEquals("com.fasterxml.jackson.core:jackson-databind", bootPkgs.get(0).packageName);
        assertEquals("2.13.0", bootPkgs.get(0).version);

        // 4. WAR archive with WEB-INF/lib/*.jar
        File warFile = tmp.resolve("app.war").toFile();
        try (JarOutputStream jos = new JarOutputStream(new FileOutputStream(warFile))) {
            JarEntry entry = new JarEntry("WEB-INF/lib/jackson-databind-2.13.0.jar");
            jos.putNextEntry(entry);
            jos.write(nestedBytes);
            jos.closeEntry();
        }
        URL warUrl = new URL("jar:" + warFile.toURI().toURL() + "!/WEB-INF/lib/jackson-databind-2.13.0.jar!/");
        List<InventoryExtractor.PackageInfo> warPkgs = InventoryExtractor.inspectLocation(
                warUrl, "com/fasterxml/jackson/databind/ObjectMapper");
        assertEquals(1, warPkgs.size());
        assertEquals("com.fasterxml.jackson.core:jackson-databind", warPkgs.get(0).packageName);
    }

    private static void writeMavenJar(File target, String groupId, String artifactId, String version) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(target)) {
            fos.write(buildMavenJarBytes(groupId, artifactId, version));
        }
    }

    private static byte[] buildMavenJarBytes(String groupId, String artifactId, String version) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (JarOutputStream jos = new JarOutputStream(baos)) {
            String path = "META-INF/maven/" + groupId + "/" + artifactId + "/pom.properties";
            jos.putNextEntry(new JarEntry(path));
            String content = "groupId=" + groupId + "\nartifactId=" + artifactId + "\nversion=" + version + "\n";
            jos.write(content.getBytes(StandardCharsets.UTF_8));
            jos.closeEntry();
        }
        return baos.toByteArray();
    }
}
