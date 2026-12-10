"use strict";

const http = require("node:http");
const vulnLib = require("vuln-lib");

function parsePort(argv) {
  const idx = argv.indexOf("--port");
  if (idx >= 0 && argv[idx + 1]) return Number(argv[idx + 1]);
  return 3000;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1");
  res.setHeader("content-type", "application/json");
  if (url.pathname === "/health") {
    res.end(JSON.stringify({ status: "ok" }));
    return;
  }
  if (url.pathname === "/eval-demo") {
    const val = url.searchParams.get("input") || "demo";
    res.end(JSON.stringify({ result: vulnLib.unsafeEvalHelper(val) }));
    return;
  }
  if (url.pathname === "/unused") {
    res.end(JSON.stringify({ result: vulnLib.unusedDeserialHelper("x") }));
    return;
  }
  res.statusCode = 404;
  res.end(JSON.stringify({ error: "not_found" }));
});

const port = parsePort(process.argv.slice(2));
server.listen(port, "127.0.0.1", () => {
  process.stdout.write(`listening:${port}\n`);
});
