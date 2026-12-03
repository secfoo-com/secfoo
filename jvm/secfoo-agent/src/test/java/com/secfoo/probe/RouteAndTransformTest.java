package com.secfoo.probe;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Principal;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;

class RouteAndTransformTest {

    // Minimal fake ServletRequest / WebFlux ServerWebExchange / JAX-RS ContainerRequestContext
    public static final class FakeServletRequest {
        private final String method;
        private final Map<String, Object> attrs;
        private final Map<String, String> headers;
        private final Principal principal;

        FakeServletRequest(String method, Map<String, Object> attrs, Map<String, String> headers, Principal principal) {
            this.method = method;
            this.attrs = attrs;
            this.headers = headers;
            this.principal = principal;
        }

        public String getMethod() { return method; }
        public Object getAttribute(String name) { return attrs.get(name); }
        public String getHeader(String name) { return headers.get(name); }
        public Principal getUserPrincipal() { return principal; }
        public String getServletPath() { return "/users/8675309"; }
        public Object[] getCookies() { return null; }
    }

    public static final class FakeWebFluxExchange {
        private final FakeReactiveRequest request;
        private final Map<String, Object> attributes;

        FakeWebFluxExchange(FakeReactiveRequest request, Map<String, Object> attributes) {
            this.request = request;
            this.attributes = attributes;
        }

        public FakeReactiveRequest getRequest() { return request; }
        public Map<String, Object> getAttributes() { return attributes; }
    }

    public static final class FakeReactiveRequest {
        private final String method;
        private final FakeHttpHeaders headers;

        FakeReactiveRequest(String method, FakeHttpHeaders headers) {
            this.method = method;
            this.headers = headers;
        }

        public String getMethodValue() { return method; }
        public FakeHttpHeaders getHeaders() { return headers; }
    }

    public static final class FakeHttpHeaders {
        private final Map<String, String> map;

        FakeHttpHeaders(Map<String, String> map) { this.map = map; }

        public String getFirst(String name) { return map.get(name); }
    }

    public static final class FakeUriInfo {
        private final List<String> templates;

        FakeUriInfo(List<String> templates) { this.templates = templates; }

        public List<String> getMatchedTemplates() { return templates; }
    }

    public static final class FakeJaxRsContext {
        private final String method;
        private final FakeUriInfo uriInfo;
        private final Map<String, String> headers;

        FakeJaxRsContext(String method, FakeUriInfo uriInfo, Map<String, String> headers) {
            this.method = method;
            this.uriInfo = uriInfo;
            this.headers = headers;
        }

        public String getMethod() { return method; }
        public FakeUriInfo getUriInfo() { return uriInfo; }
        public String getHeaderString(String name) { return headers.get(name); }
    }

    @Test
    void springMvcBestMatchingPatternAndAuthExtraction() {
        Map<String, Object> attrs = Collections.<String, Object>singletonMap(
                RouteHooks.SPRING_MVC_PATTERN_ATTR, "/users/{id}");
        Map<String, String> headers = Collections.singletonMap("Authorization", "Bearer s3cr3t-SENTINEL-73");
        FakeServletRequest req = new FakeServletRequest("GET", attrs, headers, null);

        RouteHooks.enterServlet(req);
        try {
            RouteContext.Snapshot snap = RouteContext.currentSnapshot();
            assertEquals("GET /users/{id}", snap.route);
            assertEquals("authenticated", snap.auth);
        } finally {
            RouteHooks.exitServlet();
        }
        assertNull(RouteContext.peek());
    }

    @Test
    void springWebFluxPatternAndAnonymousAuthExtraction() {
        FakeHttpHeaders headers = new FakeHttpHeaders(Collections.<String, String>emptyMap());
        FakeReactiveRequest req = new FakeReactiveRequest("POST", headers);
        Map<String, Object> attrs = Collections.<String, Object>singletonMap(
                RouteHooks.SPRING_WEBFLUX_PATTERN_ATTR, "/orders/{orderId}");
        FakeWebFluxExchange exchange = new FakeWebFluxExchange(req, attrs);

        RouteHooks.enterWebFlux(exchange);
        try {
            RouteContext.Snapshot snap = RouteContext.currentSnapshot();
            assertEquals("POST /orders/{orderId}", snap.route);
            assertEquals("anonymous", snap.auth);
        } finally {
            RouteHooks.exitWebFlux();
        }
    }

    @Test
    void jaxRsMatchedTemplatesExtraction() {
        FakeUriInfo uriInfo = new FakeUriInfo(java.util.Arrays.asList("/{id}", "/accounts"));
        FakeJaxRsContext ctx = new FakeJaxRsContext(
                "DELETE", uriInfo, Collections.singletonMap("Cookie", "JSESSIONID=secret-session"));

        RouteHooks.enterJaxRs(ctx, "DELETE", "/accounts", "/{id}");
        try {
            RouteContext.Snapshot snap = RouteContext.currentSnapshot();
            assertEquals("DELETE /accounts/{id}", snap.route);
            assertEquals("authenticated", snap.auth);
        } finally {
            RouteHooks.exitJaxRs();
        }
    }

    @Test
    void transformerInstrumentsWatchedMethodWithBranchesWithoutLoadingClasses(@TempDir Path tmp) throws Exception {
        Path wl = tmp.resolve("watchlist.json");
        String json = "{\"version\":1,\"generated_at\":\"2026-12-03T00:00:00Z\",\"entries\":[{"
                + "\"finding_fingerprint\":\"fp-asm\",\"ecosystem\":\"Maven\","
                + "\"package\":\"com.example:demo\",\"version\":\"1.0.0\","
                + "\"granularity\":\"symbol\",\"symbols\":[\"com.example.TargetKt#compute\"]"
                + "}]}";
        Files.write(wl, json.getBytes(StandardCharsets.UTF_8));

        WatchlistManager manager = new WatchlistManager(wl.toString());
        manager.reloadIfNeeded(true);
        ProbeConfig cfg = ProbeConfig.fromMap(Collections.<String, String>emptyMap(), null);
        ProbeRuntime rt = new ProbeRuntime(cfg, null, manager, new Transport.FileTransport(tmp.resolve("out.ndjson").toString()));
        SecfooTransformer transformer = new SecfooTransformer(manager, rt);

        byte[] original = generateBranchingTargetClass("com/example/TargetKt");
        byte[] transformed = transformer.transform(
                getClass().getClassLoader(), "com/example/TargetKt", null, null, original);
        assertNotNull(transformed);

        ClassLoader loader = new ClassLoader(getClass().getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) {
                if ("com.example.TargetKt".equals(name)) {
                    return defineClass(name, transformed, 0, transformed.length);
                }
                throw new RuntimeException("unexpected class load: " + name);
            }
        };
        Class<?> cls = loader.loadClass("com.example.TargetKt");
        Method m = cls.getMethod("compute", int.class);
        assertEquals(11, ((Integer) m.invoke(null, 10)).intValue());
        assertEquals(0, ((Integer) m.invoke(null, -1)).intValue());
    }

    @Test
    void concurrentThreadsKeepIndependentRouteContext() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            Future<String> f1 = pool.submit(new Callable<String>() {
                @Override
                public String call() throws Exception {
                    return SecfooContext.callWithRoute("GET", "/a/{id}", "authenticated", new Callable<String>() {
                        @Override
                        public String call() throws Exception {
                            Thread.sleep(20L);
                            return SecfooContext.currentRoute() + "|" + SecfooContext.currentAuth();
                        }
                    });
                }
            });
            Future<String> f2 = pool.submit(new Callable<String>() {
                @Override
                public String call() throws Exception {
                    return SecfooContext.callWithRoute("POST", "/b/{id}", "anonymous", new Callable<String>() {
                        @Override
                        public String call() throws Exception {
                            Thread.sleep(20L);
                            return SecfooContext.currentRoute() + "|" + SecfooContext.currentAuth();
                        }
                    });
                }
            });
            assertEquals("GET /a/{id}|authenticated", f1.get());
            assertEquals("POST /b/{id}|anonymous", f2.get());
        } finally {
            pool.shutdownNow();
        }
    }

    private static byte[] generateBranchingTargetClass(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "compute", "(I)I", null, null);
        mv.visitCode();
        Label elseLabel = new Label();
        mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitJumpInsn(Opcodes.IFLE, elseLabel);
        mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IADD);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(elseLabel);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }
}
