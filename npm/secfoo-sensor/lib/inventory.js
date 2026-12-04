"use strict";

const fs = require("node:fs");
const path = require("node:path");

/** Extract npm package name (`lodash` or `@scope/pkg`) from an import specifier. */
function packageNameFromRequest(request) {
  if (typeof request !== "string" || !request) return null;
  if (request.startsWith("node:") || request.startsWith(".") || path.isAbsolute(request)) {
    return null;
  }
  const parts = request.split("/");
  if (request.startsWith("@") && parts.length >= 2) {
    return `${parts[0]}/${parts[1]}`;
  }
  return parts[0] || null;
}

/** Walk up from a resolved JS file path to locate its nearest `package.json`. */
function findPackageMetadata(filePath, cache = new Map()) {
  if (!filePath || typeof filePath !== "string") return null;
  let cleanPath = filePath.startsWith("file://") ? decodeURIComponent(new URL(filePath).pathname) : filePath;
  if (process.platform === "win32" && /^\/[A-Za-z]:/.test(cleanPath)) cleanPath = cleanPath.slice(1);
  let dir = path.dirname(path.resolve(cleanPath));
  const visited = [];

  for (let depth = 0; depth < 12; depth += 1) {
    if (cache.has(dir)) {
      const hit = cache.get(dir);
      for (const d of visited) cache.set(d, hit);
      return hit;
    }
    visited.push(dir);
    const pkgPath = path.join(dir, "package.json");
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
        const meta =
          pkg && typeof pkg.name === "string" && pkg.name.trim()
            ? {
                name: pkg.name.trim(),
                version: typeof pkg.version === "string" && pkg.version.trim() ? pkg.version.trim() : "unknown",
                rootDir: dir,
              }
            : null;
        for (const d of visited) cache.set(d, meta);
        return meta;
      } catch {
        for (const d of visited) cache.set(d, null);
        return null;
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }

  for (const d of visited) cache.set(d, null);
  return null;
}

class InventoryTracker {
  constructor(sessionId, appRoot = null) {
    this.sessionId = sessionId;
    this.appRoot = appRoot ? path.resolve(appRoot) : null;
    this._dirCache = new Map();
    this._seen = new Set();
    this._events = [];
  }

  recordModule(resolvedFile, request = null) {
    if (!resolvedFile || typeof resolvedFile !== "string") return null;
    const reqPkg = packageNameFromRequest(request);
    // Do not emit inventory events for Secfoo's own sensor package.
    if (reqPkg === "@rakfortltd/secfoo-sensor") return null;

    const meta = findPackageMetadata(resolvedFile, this._dirCache);
    let pkgName = meta ? meta.name : null;
    let version = meta ? meta.version : "unknown";

    if (!pkgName && reqPkg) {
      pkgName = reqPkg;
    }
    if (!pkgName || pkgName === "@rakfortltd/secfoo-sensor") return null;

    // If this module is the app itself inside appRoot (not under node_modules),
    // treat it as app package only when explicitly watched, else skip polluting npm inventory.
    const normalized = path.resolve(resolvedFile);
    const inNodeModules = normalized.includes(`${path.sep}node_modules${path.sep}`);
    if (!inNodeModules && !reqPkg && this.appRoot && normalized.startsWith(this.appRoot)) {
      // Allow conformance fixtures named explicitly via `package.json`, skip unnamed scripts.
      if (!meta) return null;
    }

    const key = `${pkgName}\0${version}`;
    if (this._seen.has(key)) return null;
    this._seen.add(key);

    const ev = {
      type: "load",
      session: this.sessionId,
      ecosystem: "npm",
      package: pkgName,
      version,
      first_seen: new Date().toISOString(),
    };
    this._events.push(ev);
    return ev;
  }

  snapshot() {
    return this._events.slice();
  }
}

module.exports = {
  InventoryTracker,
  findPackageMetadata,
  packageNameFromRequest,
};
