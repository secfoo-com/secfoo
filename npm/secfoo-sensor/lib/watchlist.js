"use strict";

const fs = require("node:fs");

const RECHECK_MS = 30_000;

/**
 * Parse `#52` npm symbol notation (`pkg#export` or `@scope/pkg#Class.method`)
 * into `{ packageName, memberPath }`.
 */
function parseNpmSymbol(symbol) {
  if (typeof symbol !== "string") return null;
  const hashIdx = symbol.indexOf("#");
  if (hashIdx <= 0 || hashIdx === symbol.length - 1) return null;
  const packageName = symbol.slice(0, hashIdx).trim();
  const memberRaw = symbol.slice(hashIdx + 1).trim();
  if (!packageName || !memberRaw) return null;
  const memberPath = memberRaw.split(".").filter(Boolean);
  if (memberPath.length === 0) return null;
  return { packageName, memberPath };
}

class WatchlistManager {
  constructor(filePath = null) {
    this.filePath = filePath ? String(filePath).trim() || null : null;
    this._lastCheckMs = 0;
    this._lastMtimeMs = -1;
    this._byPackage = new Map(); // packageName -> Array<{ fingerprint, symbol, memberPath, granularity }>
    this._allTargets = [];
  }

  _loadFromDisk() {
    if (!this.filePath) return false;
    let fd;
    let stat;
    let doc;
    try {
      fd = fs.openSync(this.filePath, "r");
      stat = fs.fstatSync(fd);
      if (stat.mtimeMs === this._lastMtimeMs) return false;
      doc = JSON.parse(fs.readFileSync(fd, "utf-8"));
    } catch {
      return false;
    } finally {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close errors
        }
      }
    }
    this._lastMtimeMs = stat.mtimeMs;

    const byPkg = new Map();
    const targets = [];
    const entries = Array.isArray(doc && doc.entries) ? doc.entries : [];
    for (const entry of entries) {
      if (!entry || typeof entry !== "object") continue;
      if (entry.ecosystem && entry.ecosystem !== "npm") continue;
      const fp = String(entry.finding_fingerprint || "").trim();
      const pkg = String(entry.package || "").trim();
      const granularity = entry.granularity === "package" ? "package" : "symbol";
      const syms = Array.isArray(entry.symbols) ? entry.symbols : [];

      if (!pkg && syms.length === 0) continue;
      if (granularity === "package" || syms.length === 0) {
        if (!pkg) continue;
        const list = byPkg.get(pkg) || [];
        list.push({ fingerprint: fp, symbol: pkg, packageName: pkg, memberPath: [], granularity: "package" });
        byPkg.set(pkg, list);
        continue;
      }

      for (const sym of syms) {
        const parsed = parseNpmSymbol(sym);
        const packageName = parsed ? parsed.packageName : pkg;
        const memberPath = parsed ? parsed.memberPath : [];
        if (!packageName || memberPath.length === 0) continue;
        const item = {
          fingerprint: fp,
          symbol: sym,
          packageName,
          memberPath,
          granularity: "symbol",
        };
        const list = byPkg.get(packageName) || [];
        list.push(item);
        byPkg.set(packageName, list);
        targets.push(item);
      }
    }

    this._byPackage = byPkg;
    this._allTargets = targets;
    return true;
  }

  refreshIfNeeded(force = false) {
    const now = Date.now();
    if (!force && now - this._lastCheckMs < RECHECK_MS) return false;
    this._lastCheckMs = now;
    return this._loadFromDisk();
  }

  targetsForPackage(packageName) {
    return this._byPackage.get(packageName) || [];
  }

  watchedPackages() {
    return Array.from(this._byPackage.keys());
  }

  allSymbolTargets() {
    return this._allTargets;
  }
}

module.exports = {
  RECHECK_MS,
  WatchlistManager,
  parseNpmSymbol,
};
