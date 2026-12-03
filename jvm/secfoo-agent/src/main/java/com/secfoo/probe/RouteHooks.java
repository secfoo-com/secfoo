package com.secfoo.probe;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Reflective route and auth extraction for Servlet (javax + jakarta), Spring MVC,
 * Spring WebFlux, and JAX-RS (#69). Uses zero compile-time framework dependencies
 * so the agent works across any framework version without linkage conflicts.
 */
public final class RouteHooks {
    public static final String SPRING_MVC_PATTERN_ATTR =
            "org.springframework.web.servlet.HandlerMapping.bestMatchingPattern";
    public static final String SPRING_WEBFLUX_PATTERN_ATTR =
            "org.springframework.web.reactive.HandlerMapping.bestMatchingPattern";
    public static final String SECFOO_ROUTE_ATTR = "secfoo.route";

    private static final ConcurrentHashMap<Class<?>, Class<?>> METHOD_CACHE = new ConcurrentHashMap<Class<?>, Class<?>>();

    private RouteHooks() {}

    // ---------- Servlet / Spring MVC hooks (called from instrumented HttpServlet.service / Filter.doFilter) ----------

    public static void enterServlet(Object request) {
        try {
            if (request == null) {
                RouteContext.push("unknown", "unknown", null);
                return;
            }
            String method = safeString(invokeNoArg(request, "getMethod"));
            String auth = detectServletAuth(request);
            String initialRoute = extractServletRoute(request, method);
            RouteContext.push(initialRoute, auth, request);
        } catch (Throwable ignored) {
            RouteContext.push("unknown", "unknown", null);
        }
    }

    public static void exitServlet() {
        try {
            RouteContext.Frame frame = RouteContext.peek();
            if (frame != null) {
                if (!frame.resolved && frame.requestCarrier != null) {
                    resolveFrame(frame);
                }
                if (frame.route != null && !"unknown".equals(frame.route)) {
                    ProbeRuntime.recordRoute(frame.route);
                }
            }
        } catch (Throwable ignored) {
            // fail-open
        } finally {
            RouteContext.pop();
        }
    }

    // ---------- Spring WebFlux hook (called from instrumented DispatcherHandler.handle) ----------

    public static void enterWebFlux(Object exchange) {
        try {
            if (exchange == null) {
                RouteContext.push("unknown", "unknown", null);
                return;
            }
            String route = extractWebFluxRoute(exchange);
            String auth = detectWebFluxAuth(exchange);
            RouteContext.push(route, auth, exchange);
        } catch (Throwable ignored) {
            RouteContext.push("unknown", "unknown", null);
        }
    }

    public static void exitWebFlux() {
        exitServlet();
    }

    // ---------- JAX-RS hook (called from instrumented @Path resource methods or ContainerRequestFilter) ----------

    public static void enterJaxRs(Object resourceOrContext, String httpMethod, String classPath, String methodPath) {
        try {
            String template = joinPaths(classPath, methodPath);
            String route = RouteContext.sanitizeRouteTemplate(httpMethod, template);
            String auth = "unknown";
            if (resourceOrContext != null && hasMethod(resourceOrContext.getClass(), "getHeaderString", String.class)) {
                route = extractJaxRsContextRoute(resourceOrContext, route);
                auth = detectJaxRsAuth(resourceOrContext);
            }
            RouteContext.push(route, auth, null);
            if (!"unknown".equals(route)) {
                ProbeRuntime.recordRoute(route);
            }
        } catch (Throwable ignored) {
            RouteContext.push("unknown", "unknown", null);
        }
    }

    public static void exitJaxRs() {
        RouteContext.pop();
    }

    public static void resolveFrame(RouteContext.Frame frame) {
        if (frame == null || frame.resolved) {
            return;
        }
        frame.resolved = true;
        Object carrier = frame.requestCarrier;
        if (carrier == null) {
            return;
        }
        try {
            if (hasMethod(carrier.getClass(), "getAttribute", String.class)) {
                String method = safeString(invokeNoArg(carrier, "getMethod"));
                String route = extractServletRoute(carrier, method);
                if (!"unknown".equals(route)) {
                    frame.route = route;
                }
                String auth = detectServletAuth(carrier);
                if (!"unknown".equals(auth)) {
                    frame.auth = auth;
                }
            } else if (hasMethod(carrier.getClass(), "getAttributes")) {
                String route = extractWebFluxRoute(carrier);
                if (!"unknown".equals(route)) {
                    frame.route = route;
                }
            }
        } catch (Throwable ignored) {
            // fail-open
        }
    }

    // ---------- Servlet + Spring MVC extraction ----------

    static String extractServletRoute(Object request, String method) {
        // 1. Spring MVC bestMatchingPattern attribute (set by DispatcherServlet)
        Object bestPattern = invokeOneArg(request, "getAttribute", String.class, SPRING_MVC_PATTERN_ATTR);
        if (bestPattern != null) {
            String candidate = RouteContext.sanitizeRouteTemplate(method, String.valueOf(bestPattern));
            if (!"unknown".equals(candidate)) {
                return candidate;
            }
        }
        // 2. Explicit secfoo.route attribute if present
        Object explicit = invokeOneArg(request, "getAttribute", String.class, SECFOO_ROUTE_ATTR);
        if (explicit != null) {
            String candidate = RouteContext.sanitizeRouteTemplate(method, String.valueOf(explicit));
            if (!"unknown".equals(candidate)) {
                return candidate;
            }
        }
        // 3. Servlet 4.0+ / Jakarta HttpServletMapping.getPattern() (returns route pattern, never query/IDs)
        Object mapping = invokeNoArg(request, "getHttpServletMapping");
        if (mapping != null) {
            String pattern = safeString(invokeNoArg(mapping, "getPattern"));
            if (pattern != null && !pattern.isEmpty() && !"/*".equals(pattern) && !"/".equals(pattern)) {
                String candidate = RouteContext.sanitizeRouteTemplate(method, pattern);
                if (!"unknown".equals(candidate)) {
                    return candidate;
                }
            }
        }
        // 4. Servlet mapping prefix (getServletPath is the matched servlet mapping, never pathInfo/queryString)
        String servletPath = safeString(invokeNoArg(request, "getServletPath"));
        if (servletPath != null && !servletPath.isEmpty() && !looksNumericSegment(servletPath)) {
            return RouteContext.sanitizeRouteTemplate(method, servletPath);
        }
        return "unknown";
    }

    static String detectServletAuth(Object request) {
        try {
            Object principal = invokeNoArg(request, "getUserPrincipal");
            if (principal != null) {
                return "authenticated";
            }
            String authHeader = safeString(invokeOneArg(request, "getHeader", String.class, "Authorization"));
            if (authHeader != null && !authHeader.trim().isEmpty()) {
                return "authenticated";
            }
            Object cookiesObj = invokeNoArg(request, "getCookies");
            if (cookiesObj instanceof Object[]) {
                for (Object cookie : (Object[]) cookiesObj) {
                    if (cookie == null) {
                        continue;
                    }
                    String name = safeString(invokeNoArg(cookie, "getName"));
                    if (RouteContext.isSessionCookieName(name)) {
                        return "authenticated";
                    }
                }
            }
            String cookieHeader = safeString(invokeOneArg(request, "getHeader", String.class, "Cookie"));
            if (RouteContext.hasSessionCookieInHeader(cookieHeader)) {
                return "authenticated";
            }
            if (hasMethod(request.getClass(), "getHeader", String.class)) {
                return "anonymous";
            }
        } catch (Throwable ignored) {
            // fail-open
        }
        return "unknown";
    }

    // ---------- Spring WebFlux extraction ----------

    @SuppressWarnings("unchecked")
    static String extractWebFluxRoute(Object exchange) {
        Object request = invokeNoArg(exchange, "getRequest");
        String method = request != null ? extractReactiveMethod(request) : null;
        Object attrsObj = invokeNoArg(exchange, "getAttributes");
        if (attrsObj instanceof Map) {
            Map<Object, Object> attrs = (Map<Object, Object>) attrsObj;
            Object pattern = attrs.get(SPRING_WEBFLUX_PATTERN_ATTR);
            if (pattern != null) {
                String patternStr = safeString(invokeNoArg(pattern, "getPatternString"));
                if (patternStr == null) {
                    patternStr = String.valueOf(pattern);
                }
                String candidate = RouteContext.sanitizeRouteTemplate(method, patternStr);
                if (!"unknown".equals(candidate)) {
                    return candidate;
                }
            }
        }
        return "unknown";
    }

    static String detectWebFluxAuth(Object exchange) {
        try {
            Object request = invokeNoArg(exchange, "getRequest");
            if (request == null) {
                return "unknown";
            }
            Object headers = invokeNoArg(request, "getHeaders");
            if (headers != null) {
                String auth = safeString(invokeOneArg(headers, "getFirst", String.class, "Authorization"));
                if (auth != null && !auth.trim().isEmpty()) {
                    return "authenticated";
                }
                String cookie = safeString(invokeOneArg(headers, "getFirst", String.class, "Cookie"));
                if (RouteContext.hasSessionCookieInHeader(cookie)) {
                    return "authenticated";
                }
                return "anonymous";
            }
        } catch (Throwable ignored) {
            // fail-open
        }
        return "unknown";
    }

    private static String extractReactiveMethod(Object request) {
        Object methodObj = invokeNoArg(request, "getMethod");
        if (methodObj != null) {
            String name = safeString(invokeNoArg(methodObj, "name"));
            if (name != null) {
                return name;
            }
            return methodObj.toString();
        }
        return safeString(invokeNoArg(request, "getMethodValue"));
    }

    // ---------- JAX-RS extraction ----------

    static String extractJaxRsContextRoute(Object containerRequestContext, String fallback) {
        String method = safeString(invokeNoArg(containerRequestContext, "getMethod"));
        Object uriInfo = invokeNoArg(containerRequestContext, "getUriInfo");
        if (uriInfo != null) {
            Object templates = invokeNoArg(uriInfo, "getMatchedTemplates");
            if (templates instanceof List && !((List<?>) templates).isEmpty()) {
                List<?> list = (List<?>) templates;
                StringBuilder combined = new StringBuilder();
                for (int i = list.size() - 1; i >= 0; i--) {
                    Object tpl = list.get(i);
                    String str = safeString(invokeNoArg(tpl, "getTemplate"));
                    if (str == null && tpl != null) {
                        str = tpl.toString();
                    }
                    if (str != null && !str.isEmpty()) {
                        if (!str.startsWith("/")) {
                            combined.append('/');
                        }
                        combined.append(str);
                    }
                }
                String candidate = RouteContext.sanitizeRouteTemplate(method, combined.toString());
                if (!"unknown".equals(candidate)) {
                    return candidate;
                }
            }
        }
        return fallback;
    }

    static String detectJaxRsAuth(Object containerRequestContext) {
        Object secCtx = invokeNoArg(containerRequestContext, "getSecurityContext");
        if (secCtx != null && invokeNoArg(secCtx, "getUserPrincipal") != null) {
            return "authenticated";
        }
        String auth = safeString(invokeOneArg(containerRequestContext, "getHeaderString", String.class, "Authorization"));
        if (auth != null && !auth.trim().isEmpty()) {
            return "authenticated";
        }
        String cookie = safeString(invokeOneArg(containerRequestContext, "getHeaderString", String.class, "Cookie"));
        if (RouteContext.hasSessionCookieInHeader(cookie)) {
            return "authenticated";
        }
        return "anonymous";
    }

    public static String readJaxRsAnnotationPath(Annotation[] annotations) {
        if (annotations == null) {
            return null;
        }
        for (Annotation ann : annotations) {
            String name = ann.annotationType().getName();
            if ("javax.ws.rs.Path".equals(name) || "jakarta.ws.rs.Path".equals(name)) {
                return safeString(invokeNoArg(ann, "value"));
            }
        }
        return null;
    }

    static String joinPaths(String classPath, String methodPath) {
        String a = classPath == null ? "" : classPath.trim();
        String b = methodPath == null ? "" : methodPath.trim();
        if (a.isEmpty() && b.isEmpty()) {
            return "";
        }
        if (a.isEmpty()) {
            return b;
        }
        if (b.isEmpty()) {
            return a;
        }
        if (a.endsWith("/") && b.startsWith("/")) {
            return a + b.substring(1);
        }
        if (!a.endsWith("/") && !b.startsWith("/")) {
            return a + "/" + b;
        }
        return a + b;
    }

    private static boolean looksNumericSegment(String path) {
        for (String seg : path.split("/")) {
            if (!seg.isEmpty()) {
                boolean allDigits = true;
                for (int i = 0; i < seg.length(); i++) {
                    if (!Character.isDigit(seg.charAt(i))) {
                        allDigits = false;
                        break;
                    }
                }
                if (allDigits) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasMethod(Class<?> cls, String name, Class<?>... params) {
        try {
            cls.getMethod(name, params);
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    private static Object invokeNoArg(Object target, String methodName) {
        if (target == null) {
            return null;
        }
        try {
            Method m = target.getClass().getMethod(methodName);
            m.setAccessible(true);
            return m.invoke(target);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object invokeOneArg(Object target, String methodName, Class<?> paramType, Object arg) {
        if (target == null) {
            return null;
        }
        try {
            Method m = target.getClass().getMethod(methodName, paramType);
            m.setAccessible(true);
            return m.invoke(target, arg);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String safeString(Object obj) {
        return obj == null ? null : String.valueOf(obj);
    }
}
