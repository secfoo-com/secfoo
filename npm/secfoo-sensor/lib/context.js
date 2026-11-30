"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const { AsyncLocalStorage } = require("node:async_hooks");

const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"]);
const UNSAFE_ROUTE_RE = /:\/\/|[?#\r\n\t]/;
const JOB_SAFE_RE = /[^A-Za-z0-9._:/-]+/g;
const SESSION_COOKIE_NAMES = new Set([
  "session",
  "sessionid",
  "session_id",
  "sid",
  "connect.sid",
  "phpsessid",
  "jsessionid",
  "auth",
  "auth_token",
  "access_token",
  "jwt",
  "_session",
]);

const storage = new AsyncLocalStorage();

function sanitizeRouteTemplate(method, template) {
  if (typeof template !== "string") return "unknown";
  const raw = template.trim();
  if (!raw || raw.length > 512 || UNSAFE_ROUTE_RE.test(raw)) return "unknown";
  // Express uses :param; normalize cleanly to {param} unless already braced.
  let normalized = raw.replace(/:([A-Za-z_][A-Za-z0-9_]*)/g, "{$1}");
  if (!normalized.startsWith("/")) {
    normalized = "/" + normalized.replace(/^\/+/, "");
  }
  if (normalized !== "/" && normalized.endsWith("/")) {
    normalized = normalized.slice(0, -1);
  }
  if (normalized.includes(" ")) return "unknown";
  const verb = typeof method === "string" ? method.trim().toUpperCase() : "";
  return HTTP_METHODS.has(verb) ? `${verb} ${normalized}` : normalized;
}

function hasSessionCookie(rawCookie) {
  if (typeof rawCookie !== "string" || !rawCookie) return false;
  for (const part of rawCookie.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim().toLowerCase();
    const val = part.slice(eq + 1).trim();
    if (!val) continue;
    if (SESSION_COOKIE_NAMES.has(name) || name.includes("session")) return true;
  }
  return false;
}

function detectAuthState({ frameworkAuthenticated = null, headers = null } = {}) {
  if (frameworkAuthenticated === true) return "authenticated";
  let authSeen = false;
  let sessionCookieSeen = false;
  if (headers && typeof headers === "object") {
    const authHeader = headers.authorization ?? headers.Authorization;
    if (typeof authHeader === "string" && authHeader.trim().length > 0) {
      authSeen = true;
    }
    const cookieHeader = headers.cookie ?? headers.Cookie;
    if (typeof cookieHeader === "string" && hasSessionCookie(cookieHeader)) {
      sessionCookieSeen = true;
    }
  }
  if (authSeen || sessionCookieSeen) return "authenticated";
  if (frameworkAuthenticated === false || headers !== null) return "anonymous";
  return "unknown";
}

function getContext() {
  const state = storage.getStore();
  if (!state) return { route: "unknown", auth: "unknown" };
  if (typeof state.resolve === "function" && !state.resolved) {
    const { route, auth } = state.resolve();
    state.route = route || "unknown";
    state.auth = auth || "unknown";
    if (state.route !== "unknown") state.resolved = true;
  }
  return { route: state.route, auth: state.auth };
}

function runWithRequest(fn, { route = "unknown", auth = "unknown", resolve = null, onRoute = null } = {}) {
  const state = {
    route,
    auth,
    resolve,
    resolved: typeof resolve !== "function",
  };
  return storage.run(state, () => {
    try {
      const result = fn();
      if (result && typeof result.finally === "function") {
        return result.finally(() => {
          const finalCtx = getContext();
          if (onRoute && finalCtx.route && finalCtx.route !== "unknown") {
            onRoute(finalCtx.route);
          }
        });
      }
      const finalCtx = getContext();
      if (onRoute && finalCtx.route && finalCtx.route !== "unknown") {
        onRoute(finalCtx.route);
      }
      return result;
    } catch (err) {
      const finalCtx = getContext();
      if (onRoute && finalCtx.route && finalCtx.route !== "unknown") {
        onRoute(finalCtx.route);
      }
      throw err;
    }
  });
}

// Index-based trim: a `/^[-/]+|[-/]+$/` regex is quadratic on long runs of
// '-' (CodeQL js/polynomial-redos), and job names come from library callers.
function trimDashesAndSlashes(text) {
  let start = 0;
  let end = text.length;
  while (start < end && (text[start] === "-" || text[start] === "/")) start += 1;
  while (end > start && (text[end - 1] === "-" || text[end - 1] === "/")) end -= 1;
  return text.slice(start, end);
}

function runWithJob(name, fn) {
  const cleaned = trimDashesAndSlashes(String(name || "").trim().replace(JOB_SAFE_RE, "-"));
  const route = `job:${(cleaned || "unknown").slice(0, 200)}`;
  return storage.run({ route, auth: "unknown", resolved: true }, fn);
}

class NodeHitCollector {
  constructor() {
    this.sessionId = crypto.randomUUID();
    this.startedAt = new Date().toISOString();
    this.hits = new Map();
    this.routesSeen = new Map();
  }

  recordRoute(route) {
    if (!route || route === "unknown" || route === "startup" || route.startsWith("job:")) return;
    this.routesSeen.set(route, (this.routesSeen.get(route) || 0) + 1);
  }

  recordHit(fingerprint, symbol) {
    const { route, auth } = getContext();
    const key = `${fingerprint}\0${symbol}\0${route}\0${auth}`;
    const now = Date.now();
    const existing = this.hits.get(key);
    if (existing) {
      existing.count += 1;
      existing.lastSeen = now;
      return;
    }
    this.hits.set(key, {
      fingerprint,
      symbol,
      route,
      auth,
      count: 1,
      firstSeen: now,
      lastSeen: now,
    });
  }

  snapshot() {
    const routesObj = {};
    for (const [k, v] of Array.from(this.routesSeen.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
      routesObj[k] = v;
    }
    const session = {
      type: "session",
      id: this.sessionId,
      language: "node",
      runtime: process.versions.node,
      source: "sensor",
      started_at: this.startedAt,
      ended_at: new Date().toISOString(),
      instance: os.hostname(),
    };
    if (Object.keys(routesObj).length > 0) {
      session.routes_seen = routesObj;
    }
    const events = [session];
    for (const item of this.hits.values()) {
      const hit = {
        type: "hit",
        session: this.sessionId,
        finding_fingerprint: item.fingerprint,
        symbol: item.symbol,
        route: item.route,
        count: item.count,
        first_seen: new Date(item.firstSeen).toISOString(),
        last_seen: new Date(item.lastSeen).toISOString(),
      };
      if (item.auth === "anonymous" || item.auth === "authenticated") {
        hit.auth = item.auth;
      }
      events.push(hit);
    }
    return events;
  }

  flushToFile(filePath) {
    const target = String(filePath).replace("{pid}", String(process.pid));
    const lines = this.snapshot().map((e) => JSON.stringify(e)).join("\n") + "\n";
    fs.writeFileSync(target, lines, "utf8");
  }
}

module.exports = {
  NodeHitCollector,
  detectAuthState,
  getContext,
  runWithJob,
  runWithRequest,
  sanitizeRouteTemplate,
};
