"use strict";

const crypto = require("node:crypto");
const path = require("node:path");
const { getContext } = require("./context");
const { V8CoverageTracker } = require("./coverage");
const { applyTargetsToExports, applyWatchlistReload, createFunctionWrapper, installCjsHook, uninstallCjsHook } = require("./hooks");
const { InventoryTracker } = require("./inventory");
const { clampFlushSeconds, createTransportFromEnv } = require("./transport");
const { WatchlistManager } = require("./watchlist");

const MAX_STACK_FRAMES = 10;
const SENSOR_DIR = path.resolve(__dirname);
const FORBIDDEN_FRAME_RE = /:\/\/|[?#]/;

function extractAppStackFrames(appRoot = null) {
  const stack = String(new Error().stack || "");
  const lines = stack.split("\n").slice(1);
  const frames = [];
  const root = appRoot ? path.resolve(appRoot) : null;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith("at ")) continue;
    let loc = trimmed.slice(3);
    const parenOpen = loc.lastIndexOf("(");
    const parenClose = loc.lastIndexOf(")");
    if (parenOpen >= 0 && parenClose > parenOpen) {
      loc = loc.slice(parenOpen + 1, parenClose);
    }
    if (loc.startsWith("node:") || loc.startsWith("internal/")) continue;
    if (loc.startsWith("file://")) {
      try {
        let p = decodeURIComponent(new URL(loc).pathname);
        if (process.platform === "win32" && /^\/[A-Za-z]:/.test(p)) p = p.slice(1);
        loc = p;
      } catch {
        continue;
      }
    }
    // Strip trailing `:line:col` -> `file:line`
    const match = /^(.*):(\d+):(\d+)$/.exec(loc);
    if (!match) continue;
    let filePath = match[1].trim();
    const lineNo = match[2];
    if (!filePath || filePath.startsWith(SENSOR_DIR) || filePath.includes(`${path.sep}node_modules${path.sep}`)) {
      continue;
    }
    if (root && filePath.startsWith(root + path.sep)) {
      filePath = filePath.slice(root.length + 1);
    }
    const candidate = `${filePath.replace(/\\/g, "/")}:${lineNo}`;
    if (!candidate.includes(" ") && !FORBIDDEN_FRAME_RE.test(candidate)) {
      frames.push(candidate);
      if (frames.length >= MAX_STACK_FRAMES) break;
    }
  }
  return frames;
}

class SensorProbe {
  constructor() {
    this.started = false;
    this.sessionId = crypto.randomUUID();
    this.startedAt = new Date().toISOString();
    this.appRoot = process.env.SECFOO_APP_ROOT || process.cwd();
    this.watchlist = null;
    this.inventory = null;
    this.transport = null;
    this.coverage = null;
    this.flushSeconds = 10.0;
    this._sampleEvery = 1;
    this._callOrdinal = 0;
    this._hits = new Map(); // compositeKey -> { fingerprint, symbol, route, auth, count, first_seen, last_seen, stack_sample }
    this._timer = null;
    this._stopping = false;
  }

  start() {
    if (this.started) return this;
    this.started = true;

    this.flushSeconds = clampFlushSeconds(Number(process.env.SECFOO_FLUSH_INTERVAL || 10.0)) || 10.0;
    this.watchlist = new WatchlistManager(process.env.SECFOO_WATCHLIST || null);
    this.watchlist.refreshIfNeeded(true);
    this.inventory = new InventoryTracker(this.sessionId, this.appRoot);

    this.transport = createTransportFromEnv(process.env, {
      onControl: (msg) => {
        if (msg && msg.type === "welcome") {
          const next = clampFlushSeconds(msg.flush_interval);
          if (next !== null && next !== this.flushSeconds) {
            this.flushSeconds = next;
            this._rescheduleTimer();
          }
        } else if (msg && msg.type === "slow") {
          const n = Number(msg.sample_every);
          if (Number.isInteger(n) && n >= 1) this._sampleEvery = n;
        }
      },
    });

    if (process.env.SECFOO_V8_COVERAGE !== "0") {
      this.coverage = new V8CoverageTracker(this.appRoot, SENSOR_DIR);
      this.coverage.start();
    }

    installCjsHook({
      watchlist: this.watchlist,
      inventory: this.inventory,
      onHit: (target) => this.recordHit(target),
    });

    this._rescheduleTimer();
    this._installExitHooks();
    return this;
  }

  _rescheduleTimer() {
    if (this._timer) clearInterval(this._timer);
    if (!this.started || this._stopping) return;
    this._timer = setInterval(() => {
      try {
        if (this.watchlist && this.watchlist.refreshIfNeeded(false)) {
          applyWatchlistReload({ watchlist: this.watchlist, onHit: (t) => this.recordHit(t) });
        }
        this.flush();
      } catch {
        // Observe-only, fail-open
      }
    }, Math.max(50, Math.round(this.flushSeconds * 1000)));
    if (typeof this._timer.unref === "function") this._timer.unref();
  }

  _installExitHooks() {
    const onBeforeExit = () => {
      if (this._stopping) return;
      this.stop().catch(() => {});
    };
    const onSignal = () => {
      this.stop().catch(() => {});
    };
    process.once("beforeExit", onBeforeExit);
    process.once("SIGTERM", onSignal);
    process.once("SIGINT", onSignal);
  }

  recordHit(target) {
    if (!this.started) return;
    if (this._sampleEvery > 1) {
      this._callOrdinal += 1;
      if (this._callOrdinal % this._sampleEvery !== 0) return;
    }
    const ctx = getContext();
    const route = ctx.route || "unknown";
    const auth = ctx.auth || "unknown";
    const key = `${target.fingerprint}\0${target.symbol}\0${route}\0${auth}`;
    const now = new Date().toISOString();
    let entry = this._hits.get(key);
    if (!entry) {
      entry = {
        fingerprint: target.fingerprint,
        symbol: target.symbol,
        route,
        auth,
        count: 1,
        first_seen: now,
        last_seen: now,
        stack_sample: extractAppStackFrames(this.appRoot),
      };
      this._hits.set(key, entry);
    } else {
      entry.count += 1;
      entry.last_seen = now;
    }
  }

  buildBatch() {
    const cov = this.coverage ? this.coverage.collect() : { app_functions: null, functions_executed: null };
    const session = {
      type: "session",
      id: this.sessionId,
      language: "node",
      runtime: process.versions.node,
      source: "sensor",
      started_at: this.startedAt,
      last_seen: new Date().toISOString(),
    };
    if (process.env.SECFOO_APP) session.app = String(process.env.SECFOO_APP).trim();
    if (process.env.SECFOO_ENV) session.env = String(process.env.SECFOO_ENV).trim();
    if (cov.app_functions !== null) session.app_functions = cov.app_functions;
    if (cov.functions_executed !== null) session.functions_executed = cov.functions_executed;

    const loads = this.inventory ? this.inventory.snapshot() : [];
    const hits = [];
    for (const entry of this._hits.values()) {
      const h = {
        type: "hit",
        session: this.sessionId,
        finding_fingerprint: entry.fingerprint,
        symbol: entry.symbol,
        route: entry.route,
        auth: entry.auth,
        count: entry.count,
        first_seen: entry.first_seen,
        last_seen: entry.last_seen,
      };
      if (Array.isArray(entry.stack_sample) && entry.stack_sample.length > 0) {
        h.stack_sample = entry.stack_sample;
      }
      hits.push(h);
    }
    return [session, ...loads, ...hits];
  }

  flush() {
    if (!this.started || !this.transport) return false;
    return this.transport.send(this.buildBatch());
  }

  async stop() {
    if (!this.started || this._stopping) return;
    this._stopping = true;
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    try {
      this.flush();
      if (this.transport) await this.transport.close();
    } catch {
      // Never fail app teardown
    } finally {
      if (this.coverage) this.coverage.stop();
      uninstallCjsHook();
    }
  }
}

let singleton = null;

function startFromEnv() {
  if (process.env.SECFOO_SENSOR !== "1") return null;
  if (!singleton) {
    singleton = new SensorProbe().start();
  }
  return singleton;
}

function wrapNamespaceExport(pkgName, exportName, value, moduleUrl = null) {
  const probe = startFromEnv();
  if (!probe || !probe.watchlist) return value;
  if (probe.inventory && moduleUrl) {
    probe.inventory.recordModule(moduleUrl, pkgName);
  }
  const targets = probe.watchlist.targetsForPackage(pkgName);
  if (targets.length === 0) return value;
  for (const target of targets) {
    if (target.granularity !== "symbol" || !Array.isArray(target.memberPath)) continue;
    if (target.memberPath.length === 1 && target.memberPath[0] === exportName && typeof value === "function") {
      return createFunctionWrapper(value, target, (t) => probe.recordHit(t));
    }
    if (target.memberPath.length > 1 && target.memberPath[0] === exportName && value && typeof value === "object") {
      applyTargetsToExports({ [exportName]: value }, [target], (t) => probe.recordHit(t));
    }
  }
  return value;
}

module.exports = {
  SensorProbe,
  extractAppStackFrames,
  startFromEnv,
  wrapNamespaceExport,
};
