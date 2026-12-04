"use strict";

const fs = require("node:fs");
const https = require("node:https");
const net = require("node:net");
const os = require("node:os");
const zlib = require("node:zlib");

const PROTOCOL_VERSION = 1;
const PROBE_VERSION = "0.1.0";
const DIRECT_TIMEOUT_MS = 200;
const MAX_QUEUED_BATCHES = 500;
const CLOSE_DRAIN_MS = 200;

function isLoopbackHost(host) {
  const clean = String(host || "").trim().toLowerCase();
  if (clean === "localhost" || clean === "127.0.0.1" || clean === "::1" || clean === "[::1]") return true;
  const kind = net.isIP(clean);
  if (kind === 4) return clean.startsWith("127.");
  if (kind === 6) return clean === "::1";
  return false;
}

function clampFlushSeconds(val) {
  if (typeof val !== "number" || !Number.isFinite(val)) return null;
  return Math.min(Math.max(val, 0.05), 3600);
}

function buildHello() {
  return {
    type: "hello",
    protocol: PROTOCOL_VERSION,
    runtime: "node",
    runtime_version: process.versions.node,
    probe_version: PROBE_VERSION,
    pid: process.pid,
    host: process.env.HOSTNAME || os.hostname() || "node-host",
  };
}

function encodeLines(events) {
  return events.map((e) => JSON.stringify(e)).join("\n") + "\n";
}

class FileTransport {
  constructor(template) {
    this.template = template;
    this.path = template.replace(/\{pid\}/g, String(process.pid));
  }

  send(events) {
    if (!events || events.length === 0) return true;
    try {
      fs.appendFileSync(this.path, encodeLines(events), { encoding: "utf-8", mode: 0o600 });
      return true;
    } catch {
      return false;
    }
  }

  close() {
    return Promise.resolve();
  }
}

class StreamTransport {
  constructor(address, opts = {}) {
    this.address = address;
    this.onControl = typeof opts.onControl === "function" ? opts.onControl : () => {};
    this._parsed = StreamTransport.parseAddress(address);
    this._sock = null;
    this._connecting = false;
    this._closed = false;
    this._queue = []; // bounded array of JSON-lines strings
    this._helloSent = false;
    this._readBuf = "";
  }

  static parseAddress(address) {
    const parsed = new URL(address);
    const scheme = parsed.protocol.replace(":", "").toLowerCase();
    if (scheme === "tcp") {
      const host = parsed.hostname;
      const port = Number(parsed.port);
      if (!isLoopbackHost(host) || !Number.isInteger(port) || port <= 0) {
        throw new Error(`tcp:// SECFOO_SENSOR_ADDR must be loopback with a port, got ${address}`);
      }
      return { scheme: "tcp", host, port };
    }
    if (scheme === "unix") {
      const p = decodeURIComponent(parsed.pathname || "");
      if (!p) throw new Error(`unix:// address missing path: ${address}`);
      return { scheme: "unix", path: p };
    }
    if (scheme === "npipe") {
      const prefix = "npipe:////";
      if (!address.startsWith(prefix)) throw new Error(`Invalid npipe:// address: ${address}`);
      const p = "\\\\" + address.slice(prefix.length).replace(/\//g, "\\");
      return { scheme: "npipe", path: p };
    }
    throw new Error(`Unsupported stream transport ${scheme}`);
  }

  _enqueue(payloadStr) {
    if (this._queue.length >= MAX_QUEUED_BATCHES) {
      this._queue.shift(); // Drop oldest on overflow
    }
    this._queue.push(payloadStr);
  }

  _ensureSocket() {
    if (this._closed || this._sock || this._connecting) return;
    this._connecting = true;
    this._helloSent = false;

    const connectOpts =
      this._parsed.scheme === "tcp"
        ? { host: this._parsed.host, port: this._parsed.port }
        : { path: this._parsed.path };

    let sock;
    try {
      sock = net.connect(connectOpts);
    } catch {
      this._connecting = false;
      this._sock = null;
      return;
    }

    // Never hold the Node event loop open if the app is idle/exiting.
    if (typeof sock.unref === "function") sock.unref();
    this._sock = sock;

    sock.on("connect", () => {
      this._connecting = false;
      this._sendHandshakeAndQueue();
    });

    sock.on("data", (chunk) => {
      this._readBuf += chunk.toString("utf-8");
      const lines = this._readBuf.split("\n");
      this._readBuf = lines.pop() || "";
      for (const raw of lines) {
        if (!raw.trim()) continue;
        try {
          const msg = JSON.parse(raw);
          this.onControl(msg);
        } catch {
          // Ignore malformed sensor control frames
        }
      }
    });

    sock.on("error", () => {
      this._connecting = false;
      this._dropSocket();
    });

    sock.on("close", () => {
      this._connecting = false;
      if (this._sock === sock) {
        this._sock = null;
        this._helloSent = false;
      }
    });
  }

  _sendHandshakeAndQueue() {
    if (!this._sock || this._sock.destroyed || this._sock.writableEnded) return;
    try {
      if (!this._helloSent) {
        const preface = [buildHello()];
        const key = process.env.SECFOO_SENSOR_KEY;
        if (key && this._parsed.scheme === "tcp") {
          preface.push({ type: "auth", key });
        }
        this._sock.write(encodeLines(preface));
        this._helloSent = true;
      }
      while (this._queue.length > 0 && this._sock && !this._sock.destroyed) {
        const batch = this._queue.shift();
        this._sock.write(batch);
      }
    } catch {
      this._dropSocket();
    }
  }

  _dropSocket() {
    const s = this._sock;
    this._sock = null;
    this._helloSent = false;
    if (s && !s.destroyed) {
      try {
        s.destroy();
      } catch {
        // fail open
      }
    }
  }

  send(events) {
    if (this._closed || !events || events.length === 0) return false;
    const payload = encodeLines(events);
    if (this._sock && !this._sock.destroyed && !this._connecting && this._helloSent) {
      try {
        this._sock.write(payload);
        return true;
      } catch {
        this._dropSocket();
        this._enqueue(payload);
        return false;
      }
    }
    this._enqueue(payload);
    this._ensureSocket();
    return true;
  }

  close() {
    this._closed = true;
    const s = this._sock;
    if (!s || s.destroyed) {
      this._queue.length = 0;
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (s && !s.destroyed) {
          try {
            s.destroy();
          } catch {
            // Ignore close failure
          }
        }
        resolve();
      };
      const timer = setTimeout(done, CLOSE_DRAIN_MS);
      if (typeof timer.unref === "function") timer.unref();
      try {
        if (typeof s.ref === "function") s.ref();
        if (this._connecting) {
          s.once("connect", () => {
            this._sendHandshakeAndQueue();
            s.end();
          });
        } else {
          this._sendHandshakeAndQueue();
          s.end();
        }
        s.once("close", done);
      } catch {
        done();
      }
    });
  }
}

class DirectHttpsTransport {
  constructor(address) {
    const keyFile = (process.env.SECFOO_API_KEY_FILE || "").trim();
    const apiKey = keyFile
      ? fs.readFileSync(keyFile, "utf-8").trim()
      : (process.env.SECFOO_API_KEY || "").trim();
    const project = (process.env.SECFOO_PROJECT || "").trim();
    if (!apiKey || !project) {
      throw new Error("Direct HTTPS transport requires SECFOO_API_KEY[_FILE] and SECFOO_PROJECT");
    }
    const base = new URL(address);
    const params = new URLSearchParams({ project });
    if (process.env.SECFOO_APP) params.set("app", process.env.SECFOO_APP.trim());
    if (process.env.SECFOO_ENV) params.set("env", process.env.SECFOO_ENV.trim());
    this.endpoint = new URL(`/api/runtime/v1/events?${params.toString()}`, base.origin);
    this.apiKey = apiKey;
  }

  send(events) {
    if (!events || events.length === 0) return false;
    try {
      const gz = zlib.gzipSync(Buffer.from(encodeLines(events), "utf-8"));
      const req = https.request(
        this.endpoint,
        {
          method: "POST",
          timeout: DIRECT_TIMEOUT_MS,
          headers: {
            Authorization: `Bearer ${this.apiKey}`,
            "Content-Encoding": "gzip",
            "Content-Type": "application/x-ndjson",
            "Content-Length": gz.length,
          },
        },
        (res) => {
          res.resume();
        },
      );
      req.on("error", () => {});
      req.on("timeout", () => req.destroy());
      if (req.socket && typeof req.socket.unref === "function") req.socket.unref();
      req.end(gz);
      return true;
    } catch {
      return false;
    }
  }

  close() {
    return Promise.resolve();
  }
}

class NullTransport {
  send() {
    return false;
  }
  close() {
    return Promise.resolve();
  }
}

function createTransportFromEnv(env = process.env, opts = {}) {
  const addr = String(env.SECFOO_SENSOR_ADDR || "").trim();
  if (!addr) {
    const out = String(env.SECFOO_EVENTS_OUT || "").trim();
    return out ? new FileTransport(out) : new NullTransport();
  }
  if (addr.startsWith("file://")) {
    let p = decodeURIComponent(new URL(addr).pathname);
    if (process.platform === "win32" && /^\/[A-Za-z]:/.test(p)) p = p.slice(1);
    return new FileTransport(p);
  }
  if (addr.startsWith("https://")) {
    return new DirectHttpsTransport(addr);
  }
  if (addr.startsWith("tcp://") || addr.startsWith("unix://") || addr.startsWith("npipe://")) {
    return new StreamTransport(addr, opts);
  }
  throw new Error(`Unsupported SECFOO_SENSOR_ADDR: ${addr}`);
}

module.exports = {
  CLOSE_DRAIN_MS,
  DirectHttpsTransport,
  FileTransport,
  NullTransport,
  PROTOCOL_VERSION,
  PROBE_VERSION,
  StreamTransport,
  buildHello,
  clampFlushSeconds,
  createTransportFromEnv,
  encodeLines,
};
