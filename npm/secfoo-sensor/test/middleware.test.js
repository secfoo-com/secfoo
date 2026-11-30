"use strict";

const assert = require("node:assert/strict");
const { describe, it } = require("node:test");

const {
  NodeHitCollector,
  expressMiddleware,
  fastifyPlugin,
  getContext,
  runWithJob,
  sanitizeRouteTemplate,
} = require("../index");

describe("Node AsyncLocalStorage route and auth attribution (#69)", () => {
  it("normalizes templates and rejects concrete URLs/query strings cleanly", () => {
    assert.equal(sanitizeRouteTemplate("get", "/users/:id"), "GET /users/{id}");
    assert.equal(sanitizeRouteTemplate("POST", "/upload"), "POST /upload");
    assert.equal(sanitizeRouteTemplate("GET", "/users/8675309?token=s3cr3t"), "unknown");
    assert.equal(sanitizeRouteTemplate("GET", "https://example.com/a"), "unknown");
    assert.equal(sanitizeRouteTemplate("GET", null), "unknown");
  });

  it("extracts Express req.route.path, auth state, and route counts without leaking params", async () => {
    const collector = new NodeHitCollector();
    const mw = expressMiddleware(collector);
    const SENTINEL = "s3cr3t-SENTINEL-73";

    async function invokeExpress({ method, rawUrl, headers, matchedRoutePath, baseUrl = "", user = null }) {
      const finishHandlers = [];
      const req = {
        method,
        url: rawUrl,
        originalUrl: rawUrl,
        baseUrl,
        headers,
        user,
        route: null,
      };
      const res = {
        on(ev, cb) {
          if (ev === "finish") finishHandlers.push(cb);
        },
      };
      await new Promise((resolve) => {
        mw(req, res, async () => {
          // Simulate Express setting req.route during router dispatch before handler runs
          req.route = matchedRoutePath ? { path: matchedRoutePath } : null;
          await new Promise((r) => setTimeout(r, 5));
          collector.recordHit("fp-express-1", "yaml.load");
          for (const h of finishHandlers) h();
          resolve();
        });
      });
    }

    // Concurrent anonymous + authenticated requests stay isolated inside AsyncLocalStorage
    await Promise.all([
      invokeExpress({
        method: "GET",
        rawUrl: `/users/8675309?token=${SENTINEL}`,
        headers: {},
        matchedRoutePath: "/users/:id",
      }),
      invokeExpress({
        method: "POST",
        rawUrl: "/orders/99?debug=1",
        baseUrl: "/api",
        headers: { authorization: `Bearer ${SENTINEL}` },
        matchedRoutePath: "/orders/:orderId",
      }),
    ]);

    const events = collector.snapshot();
    const serialized = JSON.stringify(events);
    assert.equal(serialized.includes(SENTINEL), false);
    assert.equal(serialized.includes("8675309"), false);

    const session = events.find((e) => e.type === "session");
    assert.deepEqual(session.routes_seen, {
      "GET /users/{id}": 1,
      "POST /api/orders/{orderId}": 1,
    });

    const hits = events.filter((e) => e.type === "hit");
    const anon = hits.find((h) => h.route === "GET /users/{id}");
    const authed = hits.find((h) => h.route === "POST /api/orders/{orderId}");
    assert.equal(anon.auth, "anonymous");
    assert.equal(authed.auth, "authenticated");
  });

  it("extracts Fastify routeOptions.url and session cookie auth cleanly", () => {
    const collector = new NodeHitCollector();
    const hooks = {};
    const fakeFastify = {
      addHook(name, fn) {
        hooks[name] = fn;
      },
    };
    fastifyPlugin(fakeFastify, { collector }, () => {});

    const request = {
      method: "POST",
      url: "/items/42?secret=abc",
      routeOptions: { method: "POST", url: "/items/:itemId" },
      headers: { cookie: "theme=dark; sessionid=secret-cookie-value" },
    };
    hooks.onRequest(request, {}, () => {
      collector.recordHit("fp-fastify-1", "lodash.template");
    });
    hooks.onResponse(request, {}, () => {});

    const events = collector.snapshot();
    const hit = events.find((e) => e.type === "hit");
    assert.equal(hit.route, "POST /items/{itemId}");
    assert.equal(hit.auth, "authenticated");
    assert.equal(JSON.stringify(events).includes("secret-cookie-value"), false);
  });

  it("tags background jobs with job:<name> outside HTTP requests", () => {
    const collector = new NodeHitCollector();
    assert.deepEqual(getContext(), { route: "unknown", auth: "unknown" });
    runWithJob("nightly-sync", () => {
      collector.recordHit("fp-job", "tar.extract");
    });
    const hit = collector.snapshot().find((e) => e.type === "hit");
    assert.equal(hit.route, "job:nightly-sync");
    assert.equal(hit.auth, undefined);
  });
});
