package com.secfoo.examples.springboot;

import org.apache.logging.log4j.core.lookup.JndiLookup;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;

/**
 * Spring Boot sample app verifying Spring MVC BEST_MATCHING_PATTERN_ATTRIBUTE
 * route attribution, BOOT-INF/lib inventory extraction, and #73 conformance (#74).
 */
@SpringBootApplication
@RestController
public class SpringSampleApp {
    public static volatile int sink = 0;
    private final JndiLookup jndi = new JndiLookup();

    @GetMapping("/users/{id}")
    public String getUser(
            @PathVariable("id") String id,
            @RequestParam(value = "token", required = false, defaultValue = "") String token,
            @RequestHeader(value = "Authorization", required = false, defaultValue = "") String auth) {
        String out = jndi.lookup(id + ":" + token + ":" + auth);
        sink += out.length();
        return "ok";
    }

    @GetMapping("/safe")
    public String safe() {
        sink += 1;
        return "safe";
    }

    public static void main(String[] args) throws Exception {
        String step = System.getenv("SECFOO_CONFORMANCE_STEP");
        if (step == null || step.isEmpty()) {
            step = "call";
        }
        String sentinel = System.getenv("SECFOO_CONFORMANCE_SENTINEL");
        String secret = sentinel != null ? sentinel : "";

        if ("loop".equals(step)) {
            JndiLookup direct = new JndiLookup();
            String nRaw = System.getenv("SECFOO_CONFORMANCE_N");
            int n = (nRaw != null && !nRaw.isEmpty()) ? Integer.parseInt(nRaw) : 100000;
            int acc = 0;
            for (int i = 0; i < n; i++) {
                acc += direct.lookup("payload").length();
            }
            sink = acc;
            System.out.println("conformance step " + step + " ok");
            return;
        }

        SpringApplication app = new SpringApplication(SpringSampleApp.class);
        Map<String, Object> props = new HashMap<String, Object>();
        props.put("server.port", "0");
        props.put("logging.level.root", "WARN");
        props.put("spring.main.banner-mode", "off");
        app.setDefaultProperties(props);

        ConfigurableApplicationContext ctx = app.run(args);
        try {
            int port = ((ServletWebServerApplicationContext) ctx).getWebServer().getPort();
            JndiLookup direct = new JndiLookup();

            if ("call".equals(step)) {
                for (int i = 0; i < 3; i++) {
                    sink += direct.lookup("payload").length();
                }
            } else if ("nocall".equals(step)) {
                httpGet("http://127.0.0.1:" + port + "/safe", null);
            } else if ("request".equals(step)) {
                httpGet("http://127.0.0.1:" + port + "/users/8675309?token=" + secret, "Bearer " + secret);
            } else if ("slow".equals(step)) {
                long deadline = System.nanoTime() + 1_500_000_000L;
                while (System.nanoTime() < deadline) {
                    sink += direct.lookup("payload").length();
                    Thread.sleep(50L);
                }
            } else {
                System.err.println("unknown step: " + step);
                System.exit(2);
                return;
            }
            System.out.println("conformance step " + step + " ok");
        } finally {
            SpringApplication.exit(ctx, () -> 0);
        }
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
