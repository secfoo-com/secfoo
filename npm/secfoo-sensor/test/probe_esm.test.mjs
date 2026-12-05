import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REGISTER_URL = pathToFileURL(path.resolve(TEST_DIR, "..", "register.mjs")).href;

test("ESM module.register wraps watched named exports and preserves default class instanceof", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secfoo-node-esm-"));
  try {
    const modDir = path.join(dir, "node_modules", "esm-vuln");
    fs.mkdirSync(modDir, { recursive: true });
    fs.writeFileSync(
      path.join(modDir, "package.json"),
      JSON.stringify({ name: "esm-vuln", version: "2.0.1", type: "module", main: "./index.mjs" }),
    );
    fs.writeFileSync(
      path.join(modDir, "index.mjs"),
      [
        "export function danger(x) { return `out:${x}`; }",
        "export default class Client { constructor(id) { this.id = id; } }",
      ].join("\n"),
    );

    const watchlist = path.join(dir, "watchlist.json");
    fs.writeFileSync(
      watchlist,
      JSON.stringify({
        version: 1,
        entries: [
          {
            finding_fingerprint: "fp-esm-1",
            ecosystem: "npm",
            package: "esm-vuln",
            version: "2.0.1",
            granularity: "symbol",
            symbols: ["esm-vuln#danger", "esm-vuln#default"],
          },
        ],
      }),
    );

    const outFile = path.join(dir, "events.ndjson");
    const appFile = path.join(dir, "app.mjs");
    fs.writeFileSync(
      appFile,
      [
        "import assert from 'node:assert/strict';",
        "import Client, { danger } from 'esm-vuln';",
        "assert.equal(danger('arg-SECRET'), 'out:arg-SECRET');",
        "const c = new Client(99);",
        "assert.equal(c instanceof Client, true);",
        "assert.equal(c.id, 99);",
      ].join("\n"),
    );

    const res = spawnSync(process.execPath, ["--import", REGISTER_URL, appFile], {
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
    const lines = fs
      .readFileSync(outFile, "utf-8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.equal(lines.some((e) => e.type === "load" && e.package === "esm-vuln" && e.version === "2.0.1"), true);
    assert.equal(lines.some((e) => e.type === "hit" && e.symbol === "esm-vuln#danger" && e.count === 1), true);
    assert.equal(lines.some((e) => e.type === "hit" && e.symbol === "esm-vuln#default" && e.count === 1), true);
    assert.equal(JSON.stringify(lines).includes("arg-SECRET"), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
