package com.secfoo.examples.servlet;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.logging.log4j.core.lookup.JndiLookup;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * Plain Servlet sample app (embedded Jetty + Jakarta Servlet) implementing the #73
 * conformance contract and Log4Shell-style route attribution (#74).
 */
public final class ServletSampleApp {
    public static volatile int sink = 0;

    private ServletSampleApp() {}

    public static final class LookupServlet extends HttpServlet {
        private final transient JndiLookup jndi = new JndiLookup();

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            req.setAttribute("secfoo.route", "/users/{id}");
            String auth = req.getHeader("Authorization");
            String token = req.getParameter("token");
            String result = jndi.lookup(String.valueOf(token) + ":" + String.valueOf(auth));
            sink += result.length();
            resp.setStatus(HttpServletResponse.SC_OK);
            resp.getWriter().write("ok");
        }
    }

    public static final class SafeServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            sink += 1;
            resp.setStatus(HttpServletResponse.SC_OK);
            resp.getWriter().write("safe");
        }
    }

    public static void main(String[] args) throws Exception {
        String step = System.getenv("SECFOO_CONFORMANCE_STEP");
        if (step == null || step.isEmpty()) {
            step = "call";
        }
        String sentinel = System.getenv("SECFOO_CONFORMANCE_SENTINEL");
        String secret = sentinel != null ? sentinel : "";
        JndiLookup jndi = new JndiLookup();

        if ("call".equals(step)) {
            for (int i = 0; i < 3; i++) {
                sink += jndi.lookup("payload").length();
            }
        } else if ("nocall".equals(step)) {
            Server server = startServer();
            try {
                int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
                httpGet("http://127.0.0.1:" + port + "/safe", null);
            } finally {
                server.stop();
            }
        } else if ("request".equals(step)) {
            Server server = startServer();
            try {
                int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
                httpGet("http://127.0.0.1:" + port + "/users/8675309?token=" + secret, "Bearer " + secret);
            } finally {
                server.stop();
            }
        } else if ("slow".equals(step)) {
            long deadline = System.nanoTime() + 1_500_000_000L;
            while (System.nanoTime() < deadline) {
                sink += jndi.lookup("payload").length();
                Thread.sleep(50L);
            }
        } else if ("loop".equals(step)) {
            String nRaw = System.getenv("SECFOO_CONFORMANCE_N");
            int n = (nRaw != null && !nRaw.isEmpty()) ? Integer.parseInt(nRaw) : 100000;
            int acc = 0;
            for (int i = 0; i < n; i++) {
                acc += jndi.lookup("payload").length();
            }
            sink = acc;
        } else {
            System.err.println("unknown step: " + step);
            System.exit(2);
            return;
        }
        System.out.println("conformance step " + step + " ok");
    }

    private static Server startServer() throws Exception {
        Server server = new Server(0);
        ServletContextHandler ctx = new ServletContextHandler(ServletContextHandler.NO_SESSIONS);
        ctx.setContextPath("/");
        ctx.addServlet(new ServletHolder(new LookupServlet()), "/users/*");
        ctx.addServlet(new ServletHolder(new SafeServlet()), "/safe");
        server.setHandler(ctx);
        server.start();
        return server;
    }

    private static void httpGet(String urlStr, String authHeader) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        conn.setRequestMethod("GET");
        if (authHeader != null) {
            conn.setRequestProperty("Authorization", authHeader);
        }
        int code = conn.getResponseCode();
        conn.disconnect();
        if (code != 200) {
            throw new IOException("Unexpected HTTP status " + code);
        }
    }
}
