"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const SENSOR_INDEX = path.resolve(__dirname, "..", "index.js");

test("inert when SECFOO_SENSOR is unset", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secfoo-node-inert-"));
  try {
    const outFile = path.join(dir, "events.ndjson");
    const appFile = path.join(dir, "app.js");
    fs.writeFileSync(appFile, "console.log('ok');\n");
    const res = spawnSync(process.execPath, ["--require", SENSOR_INDEX, appFile], {
      env: { ...process.env, SECFOO_EVENTS_OUT: outFile, SECFOO_SENSOR: "" },
      encoding: "utf-8",
    });
    assert.equal(res.status, 0);
    assert.equal(fs.existsSync(outFile), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("CJS hook preserves this, args, return, errors, instanceof, and reloads watchlist", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secfoo-node-cjs-"));
  try {
    const modDir = path.join(dir, "node_modules", "vuln-lib");
    fs.mkdirSync(modDir, { recursive: true });
    fs.writeFileSync(path.join(modDir, "package.json"), JSON.stringify({ name: "vuln-lib", version: "1.2.3" }));
    fs.writeFileSync(
      path.join(modDir, "index.js"),
      [
        "function add(a, b) { return this.offset + a + b; }",
        "function boom(msg) { throw new TypeError(msg); }",
        "function lateFn(x) { return x * 2; }",
        "class Widget { constructor(v) { this.v = v; } }",
        "Widget.kind = 'ui';",
        "module.exports = { add, boom, lateFn, Widget };",
      ].join("\n"),
    );

    const watchlist = path.join(dir, "watchlist.json");
    fs.writeFileSync(
      watchlist,
      JSON.stringify({
        version: 1,
        entries: [
          {
            finding_fingerprint: "fp-node-1",
            ecosystem: "npm",
            package: "vuln-lib",
            version: "1.2.3",
            granularity: "symbol",
            symbols: ["vuln-lib#add", "vuln-lib#boom", "vuln-lib#Widget"],
          },
        ],
      }),
    );

    const outFile = path.join(dir, "events.ndjson");
    const runnerFile = path.join(dir, "app.js");
    fs.writeFileSync(
      runnerFile,
      [
        "const assert = require('node:assert/strict');",
        "const fs = require('node:fs');",
        `const { runWithRequest, startFromEnv } = require(${JSON.stringify(SENSOR_INDEX)});`,
        "const lib = require('vuln-lib');",
        "const ctx = { offset: 10 };",
        "runWithRequest(() => {",
        "  assert.equal(lib.add.call(ctx, 2, 3), 15);",
        "  assert.throws(() => lib.boom('bad-input-SECRET'), TypeError);",
        "  const w = new lib.Widget(7);",
        "  assert.equal(w instanceof lib.Widget, true);",
        "  assert.equal(w.v, 7);",
        "  assert.equal(lib.Widget.kind, 'ui');",
        "}, { route: 'POST /orders', auth: 'authenticated' });",
        "// Mutate watchlist and trigger reload on already-loaded cached module:",
        "const wlPath = process.env.SECFOO_WATCHLIST;",
        "const doc = JSON.parse(fs.readFileSync(wlPath, 'utf-8'));",
        "doc.entries[0].symbols.push('vuln-lib#lateFn');",
        "fs.writeFileSync(wlPath, JSON.stringify(doc));",
        "const now = new Date(Date.now() + 2000);",
        "fs.utimesSync(wlPath, now, now);",
        "const probe = startFromEnv();",
        "probe.watchlist.refreshIfNeeded(true);",
        "const { applyWatchlistReload } = require(" + JSON.stringify(path.resolve(__dirname, "..", "lib", "hooks.js")) + ");",
        "applyWatchlistReload({ watchlist: probe.watchlist, onHit: (t) => probe.recordHit(t) });",
        "assert.equal(lib.lateFn(21), 42);",
      ].join("\n"),
    );

    const res = spawnSync(process.execPath, ["--require", SENSOR_INDEX, runnerFile], {
      cwd: dir,
      env: {
        ...process.env,
        SECFOO_SENSOR: "1",
        SECFOO_WATCHLIST: watchlist,
        SECFOO_EVENTS_OUT: outFile,
        SECFOO_FLUSH_INTERVAL: "0.05",
      },
      encoding: "utf-8",
    });
    assert.equal(res.status, 0, res.stderr);
    const events = fs
      .readFileSync(outFile, "utf-8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    const loads = events.filter((e) => e.type === "load" && e.package === "vuln-lib");
    assert.equal(loads.length >= 1, true);
    assert.equal(loads[0].version, "1.2.3");
    const hits = events.filter((e) => e.type === "hit");
    assert.equal(hits.some((h) => h.symbol === "vuln-lib#add" && h.route === "POST /orders" && h.auth === "authenticated"), true);
    assert.equal(hits.some((h) => h.symbol === "vuln-lib#Widget"), true);
    assert.equal(hits.some((h) => h.symbol === "vuln-lib#lateFn"), true);
    assert.equal(JSON.stringify(events).includes("bad-input-SECRET"), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
