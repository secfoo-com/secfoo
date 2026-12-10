"use strict";

const http = require("node:http");

function parseArg(name, fallback) {
  const idx = process.argv.indexOf(name);
  return idx >= 0 && process.argv[idx + 1] ? Number(process.argv[idx + 1]) : fallback;
}

function get(url) {
  return new Promise((resolve, reject) => {
    const t0 = process.hrtime.bigint();
    http.get(url, (res) => {
      res.resume();
      res.on("end", () => {
        if (res.statusCode !== 200) {
          reject(new Error(`Unexpected status ${res.statusCode} for ${url}`));
          return;
        }
        const ms = Number(process.hrtime.bigint() - t0) / 1e6;
        resolve(ms);
      });
    }).on("error", reject);
  });
}

(async () => {
  const port = parseArg("--port", 3000);
  const requests = parseArg("--requests", 20);
  const latencies = [];
  for (let i = 0; i < requests; i += 1) {
    const url = i % 2 === 0
      ? `http://127.0.0.1:${port}/eval-demo?input=u${i}`
      : `http://127.0.0.1:${port}/health`;
    latencies.push(await get(url));
  }
  process.stdout.write(JSON.stringify({ latencies_ms: latencies }) + "\n");
})().catch((err) => {
  process.stderr.write(String(err) + "\n");
  process.exit(1);
});
