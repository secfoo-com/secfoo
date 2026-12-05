"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const SENSOR_INDEX = path.resolve(__dirname, "..", "index.js");

function runBench() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secfoo-node-bench-"));
  try {
    const modDir = path.join(dir, "node_modules", "bench-pkg");
    fs.mkdirSync(modDir, { recursive: true });
    fs.writeFileSync(path.join(modDir, "package.json"), JSON.stringify({ name: "bench-pkg", version: "1.0.0" }));
    fs.writeFileSync(path.join(modDir, "index.js"), "exports.work = function work(x) { return (x * 3 + 1) | 0; };\n");
    const watchlist = path.join(dir, "watchlist.json");
    fs.writeFileSync(
      watchlist,
      JSON.stringify({
        version: 1,
        entries: [{ finding_fingerprint: "fp-b", ecosystem: "npm", package: "bench-pkg", granularity: "symbol", symbols: ["bench-pkg#work"] }],
      }),
    );
    const app = path.join(dir, "bench.js");
    fs.writeFileSync(
      app,
      [
        "const { work } = require('bench-pkg');",
        "const n = Number(process.env.BENCH_N || 200000);",
        "let acc = 0;",
        "const t0 = process.hrtime.bigint();",
        "for (let i = 0; i < n; i += 1) acc = (acc + work(i)) | 0;",
        "const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;",
        "console.log(JSON.stringify({ acc, elapsedMs }));",
      ].join("\n"),
    );

    const nSmall = 200_000;
    const nLarge = 1_000_000;
    const execOne = (n, probed) => {
      const args = probed ? ["--require", SENSOR_INDEX, app] : [app];
      const out = spawnSync(process.execPath, args, {
        cwd: dir,
        env: {
          ...process.env,
          BENCH_N: String(n),
          SECFOO_SENSOR: probed ? "1" : "",
          SECFOO_WATCHLIST: watchlist,
          SECFOO_EVENTS_OUT: path.join(dir, "events.ndjson"),
          SECFOO_V8_COVERAGE: "0",
        },
        encoding: "utf-8",
      });
      if (out.status !== 0) throw new Error(out.stderr);
      return JSON.parse(out.stdout.trim()).elapsedMs;
    };

    const barePerCallUs = ((execOne(nLarge, false) - execOne(nSmall, false)) * 1000) / (nLarge - nSmall);
    const probedPerCallUs = ((execOne(nLarge, true) - execOne(nSmall, true)) * 1000) / (nLarge - nSmall);
    const overheadUs = probedPerCallUs - barePerCallUs;
    console.log(
      JSON.stringify({
        bare_per_call_us: Number(barePerCallUs.toFixed(4)),
        probed_per_call_us: Number(probedPerCallUs.toFixed(4)),
        marginal_overhead_us: Number(overheadUs.toFixed(4)),
      }),
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

runBench();
