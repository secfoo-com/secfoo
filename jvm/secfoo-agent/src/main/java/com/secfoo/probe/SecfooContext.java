package com.secfoo.probe;

import java.util.concurrent.Callable;

/**
 * Optional public API for manual or async route/job attribution (#69).
 * Standard Servlet, Spring MVC, Spring WebFlux, and JAX-RS apps are
 * instrumented automatically by the agent without using this class.
 */
public final class SecfooContext {
    private SecfooContext() {}

    public static void runWithRoute(String method, String template, String auth, Runnable action) {
        String route = RouteContext.sanitizeRouteTemplate(method, template);
        RouteContext.push(route, auth, null);
        ProbeRuntime.recordRoute(route);
        try {
            action.run();
        } finally {
            RouteContext.pop();
        }
    }

    public static <T> T callWithRoute(String method, String template, String auth, Callable<T> action) throws Exception {
        String route = RouteContext.sanitizeRouteTemplate(method, template);
        RouteContext.push(route, auth, null);
        ProbeRuntime.recordRoute(route);
        try {
            return action.call();
        } finally {
            RouteContext.pop();
        }
    }

    public static void runWithJob(String jobName, Runnable action) {
        String job = RouteContext.sanitizeJobName(jobName);
        RouteContext.push(job, "unknown", null);
        try {
            action.run();
        } finally {
            RouteContext.pop();
        }
    }

    public static String currentRoute() {
        return RouteContext.currentSnapshot().route;
    }

    public static String currentAuth() {
        return RouteContext.currentSnapshot().auth;
    }
}
