package com.secfoo.probe;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarInputStream;
import java.util.jar.Manifest;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Extracts Maven package coordinates (#68) from loaded CodeSource locations.
 * Supports standard JARs, Spring Boot fat JARs (BOOT-INF/lib, including Spring Boot 3.2+
 * nested: URLs), WAR archives (WEB-INF/lib), and shaded/relocated package detection.
 */
public final class InventoryExtractor {
    private static final Pattern JAR_NAME_VERSION =
            Pattern.compile("^([A-Za-z0-9._-]+?)-([0-9][A-Za-z0-9._-]*)\\.jar$");
    private static final String[] SHADED_MARKERS = {
            ".shaded.", ".shadow.", ".repackaged.", ".relocated."
    };

    private final ConcurrentHashMap<String, Boolean> seenLocations = new ConcurrentHashMap<String, Boolean>();

    public static final class PackageInfo {
        public final String ecosystem = "Maven";
        public final String packageName;
        public final String version;
        public final String path;
        public final boolean shaded;

        public PackageInfo(String packageName, String version, String path, boolean shaded) {
            this.packageName = packageName;
            this.version = version;
            this.path = path;
            this.shaded = shaded;
        }
    }

    public List<PackageInfo> inspectProtectionDomain(ProtectionDomain pd, String classInternalName) {
        if (pd == null) {
            return Collections.emptyList();
        }
        CodeSource cs = pd.getCodeSource();
        if (cs == null || cs.getLocation() == null) {
            return Collections.emptyList();
        }
        URL location = cs.getLocation();
        String key = location.toString();
        if (seenLocations.putIfAbsent(key, Boolean.TRUE) != null) {
            return Collections.emptyList();
        }
        return inspectLocation(location, classInternalName);
    }

    public static List<PackageInfo> inspectLocation(URL location, String classInternalName) {
        if (location == null) {
            return Collections.emptyList();
        }
        String raw = location.toString();
        try {
            if ("file".equalsIgnoreCase(location.getProtocol())) {
                File file = new File(location.toURI());
                if (file.isFile() && file.getName().endsWith(".jar")) {
                    return inspectJarFile(file, raw, classInternalName);
                }
                return Collections.emptyList();
            }
            if ("jar".equalsIgnoreCase(location.getProtocol())) {
                // jar:file:/app/app.jar!/BOOT-INF/lib/foo-1.0.jar!/
                String inner = raw.substring("jar:".length());
                int firstBang = inner.indexOf("!/");
                if (firstBang > 0) {
                    String outerUrl = inner.substring(0, firstBang);
                    String nestedEntry = inner.substring(firstBang + 2);
                    if (nestedEntry.endsWith("!/")) {
                        nestedEntry = nestedEntry.substring(0, nestedEntry.length() - 2);
                    }
                    File outerFile = fileFromFileUrl(outerUrl);
                    if (outerFile != null && outerFile.isFile()) {
                        if (nestedEntry.isEmpty() || !nestedEntry.endsWith(".jar")) {
                            return inspectJarFile(outerFile, raw, classInternalName);
                        }
                        return inspectNestedJar(outerFile, nestedEntry, raw, classInternalName);
                    }
                }
            }
            if ("nested".equalsIgnoreCase(location.getProtocol())) {
                // Spring Boot 3.2+: nested:/app/app.jar/!BOOT-INF/lib/foo-1.0.jar
                String rest = raw.substring("nested:".length());
                int sep = rest.indexOf("/!");
                if (sep > 0) {
                    String outerPath = rest.substring(0, sep);
                    String nestedEntry = rest.substring(sep + 2);
                    if (nestedEntry.endsWith("/!")) {
                        nestedEntry = nestedEntry.substring(0, nestedEntry.length() - 2);
                    }
                    File outerFile = new File(URI.create("file:" + (outerPath.startsWith("/") ? "" : "/") + outerPath));
                    if (outerFile.isFile() && nestedEntry.endsWith(".jar")) {
                        return inspectNestedJar(outerFile, nestedEntry, raw, classInternalName);
                    }
                }
            }
        } catch (Throwable ignored) {
            // fail-open: never disrupt class loading
        }
        return Collections.emptyList();
    }

    static List<PackageInfo> inspectJarFile(File jarFile, String locationPath, String classInternalName) throws IOException {
        List<Properties> poms = new ArrayList<Properties>();
        Manifest manifest = null;
        JarFile jf = new JarFile(jarFile);
        try {
            Enumeration<JarEntry> entries = jf.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!entry.isDirectory() && name.startsWith("META-INF/maven/") && name.endsWith("/pom.properties")) {
                    InputStream is = jf.getInputStream(entry);
                    try {
                        Properties props = new Properties();
                        props.load(is);
                        if (props.getProperty("groupId") != null && props.getProperty("artifactId") != null) {
                            poms.add(props);
                        }
                    } finally {
                        is.close();
                    }
                }
            }
            manifest = jf.getManifest();
        } finally {
            jf.close();
        }
        return buildPackages(poms, manifest, jarFile.getName(), locationPath, classInternalName);
    }

    static List<PackageInfo> inspectNestedJar(
            File outerFile, String nestedEntry, String locationPath, String classInternalName) throws IOException {
        List<Properties> poms = new ArrayList<Properties>();
        Manifest manifest = null;
        ZipFile zf = new ZipFile(outerFile);
        try {
            ZipEntry entry = zf.getEntry(nestedEntry);
            if (entry == null) {
                return Collections.emptyList();
            }
            InputStream rawStream = zf.getInputStream(entry);
            JarInputStream jis = new JarInputStream(rawStream);
            try {
                manifest = jis.getManifest();
                JarEntry inner;
                while ((inner = jis.getNextJarEntry()) != null) {
                    String name = inner.getName();
                    if (!inner.isDirectory() && name.startsWith("META-INF/maven/") && name.endsWith("/pom.properties")) {
                        Properties props = new Properties();
                        props.load(jis);
                        if (props.getProperty("groupId") != null && props.getProperty("artifactId") != null) {
                            poms.add(props);
                        }
                    }
                    jis.closeEntry();
                }
            } finally {
                jis.close();
            }
        } finally {
            zf.close();
        }
        String fileName = nestedEntry.contains("/") ? nestedEntry.substring(nestedEntry.lastIndexOf('/') + 1) : nestedEntry;
        return buildPackages(poms, manifest, fileName, locationPath, classInternalName);
    }

    private static List<PackageInfo> buildPackages(
            List<Properties> poms,
            Manifest manifest,
            String jarFileName,
            String locationPath,
            String classInternalName) {
        List<PackageInfo> out = new ArrayList<PackageInfo>();
        String classDotName = classInternalName == null ? "" : classInternalName.replace('/', '.');
        boolean relocatedClass = isRelocatedPackage(classDotName);
        boolean multiPom = poms.size() > 1;

        if (!poms.isEmpty()) {
            for (Properties props : poms) {
                String groupId = props.getProperty("groupId", "").trim();
                String artifactId = props.getProperty("artifactId", "").trim();
                String version = props.getProperty("version", "").trim();
                if (groupId.isEmpty() || artifactId.isEmpty() || version.isEmpty()) {
                    continue;
                }
                boolean shaded = relocatedClass || (multiPom && !matchesGroupPrefix(classDotName, groupId));
                String coord = groupId + ":" + artifactId;
                String displayPath = shaded ? locationPath + " [shaded]" : locationPath;
                out.add(new PackageInfo(coord, version, displayPath, shaded));
            }
            if (!out.isEmpty()) {
                return out;
            }
        }

        if (manifest != null) {
            Attributes attrs = manifest.getMainAttributes();
            String symbolic = trimOrNull(attrs.getValue("Bundle-SymbolicName"));
            if (symbolic != null && symbolic.contains(";")) {
                symbolic = symbolic.substring(0, symbolic.indexOf(';')).trim();
            }
            String title = firstNonEmpty(symbolic, attrs.getValue("Implementation-Title"));
            String version = firstNonEmpty(attrs.getValue("Bundle-Version"), attrs.getValue("Implementation-Version"));
            if (title != null && version != null) {
                String displayPath = relocatedClass ? locationPath + " [shaded]" : locationPath;
                out.add(new PackageInfo(title, version, displayPath, relocatedClass));
                return out;
            }
        }

        Matcher m = JAR_NAME_VERSION.matcher(jarFileName);
        if (m.matches()) {
            String displayPath = relocatedClass ? locationPath + " [shaded]" : locationPath;
            out.add(new PackageInfo(m.group(1), m.group(2), displayPath, relocatedClass));
        }
        return out;
    }

    static boolean isRelocatedPackage(String classDotName) {
        if (classDotName == null || classDotName.isEmpty()) {
            return false;
        }
        String low = classDotName.toLowerCase(Locale.ROOT);
        for (String marker : SHADED_MARKERS) {
            if (low.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesGroupPrefix(String classDotName, String groupId) {
        if (classDotName == null || classDotName.isEmpty() || groupId == null || groupId.isEmpty()) {
            return true;
        }
        String normalizedGroup = groupId.replace('-', '.');
        return classDotName.startsWith(normalizedGroup + ".") || classDotName.startsWith(groupId + ".");
    }

    private static File fileFromFileUrl(String url) {
        try {
            if (url.startsWith("file:")) {
                return new File(URI.create(url));
            }
        } catch (Exception ignored) {
            // fall through
        }
        return null;
    }

    private static String firstNonEmpty(String a, String b) {
        String va = trimOrNull(a);
        return va != null ? va : trimOrNull(b);
    }

    private static String trimOrNull(String value) {
        if (value == null) {
            return null;
        }
        String t = value.trim();
        return t.isEmpty() ? null : t;
    }
}
