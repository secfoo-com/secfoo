"use strict";

const Module = require("node:module");
const path = require("node:path");
const { packageNameFromRequest } = require("./inventory");

const wrappedTargets = new WeakSet();
const moduleCacheRecords = []; // { pkgName, resolvedFile, exportsObj, getContainer? }
let installed = false;
let originalLoad = null;

/**
 * Wrap `fn` with a transparent Proxy so `this`, arguments, return values,
 * thrown errors, `new` construction (`instanceof`), and static properties stay
 * completely intact (#56).
 */
function createFunctionWrapper(fn, target, onHit) {
  if (typeof fn !== "function" || wrappedTargets.has(fn)) return fn;
  const wrapped = new Proxy(fn, {
    apply(inner, thisArg, args) {
      try {
        onHit(target);
      } catch {
        // Observe-only, fail-open
      }
      return Reflect.apply(inner, thisArg, args);
    },
    construct(inner, args, newTarget) {
      try {
        onHit(target);
      } catch {
        // Observe-only, fail-open
      }
      return Reflect.construct(inner, args, newTarget);
    },
  });
  wrappedTargets.add(fn);
  wrappedTargets.add(wrapped);
  return wrapped;
}

function applyTargetsToExports(exportsObj, targets, onHit) {
  if (!exportsObj || (typeof exportsObj !== "object" && typeof exportsObj !== "function")) {
    return exportsObj;
  }
  for (const target of targets) {
    if (target.granularity !== "symbol" || !Array.isArray(target.memberPath) || target.memberPath.length === 0) {
      continue;
    }
    let owner = exportsObj;
    const parts = target.memberPath;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const next = owner ? owner[parts[i]] : undefined;
      if (!next || (typeof next !== "object" && typeof next !== "function")) {
        owner = null;
        break;
      }
      owner = next;
    }
    if (!owner) continue;
    const leaf = parts[parts.length - 1];
    let current;
    try {
      current = owner[leaf];
    } catch {
      continue;
    }
    if (typeof current !== "function" || wrappedTargets.has(current)) continue;
    const desc = Object.getOwnPropertyDescriptor(owner, leaf);
    if (desc && !desc.configurable && !desc.writable) continue;
    const wrapped = createFunctionWrapper(current, target, onHit);
    try {
      owner[leaf] = wrapped;
    } catch {
      // Ignore frozen / non-writable exports
    }
  }
  return exportsObj;
}

function resolveFileQuiet(request, parent) {
  try {
    return Module._resolveFilename(request, parent, false);
  } catch {
    return null;
  }
}

function installCjsHook({ watchlist, inventory, onHit }) {
  if (installed) return;
  installed = true;
  originalLoad = Module._load;

  Module._load = function secfooWrappedLoad(request, parent, isMain) {
    const loaded = originalLoad.apply(this, arguments);
    try {
      if (typeof request === "string" && !request.startsWith("node:") && !Module.builtinModules.includes(request)) {
        const resolved = resolveFileQuiet(request, parent);
        const inv = inventory.recordModule(resolved || request, request);
        const pkgName = (inv && inv.package) || packageNameFromRequest(request);
        const candidates = [];
        if (pkgName) candidates.push(pkgName);
        if (resolved) {
          // Allow matching base filename when watched package name equals local sample file stem.
          const stem = path.basename(resolved, path.extname(resolved));
          if (stem && !candidates.includes(stem)) candidates.push(stem);
        }
        for (const cand of candidates) {
          const targets = watchlist.targetsForPackage(cand);
          if (targets.length > 0) {
            applyTargetsToExports(loaded, targets, onHit);
          }
        }
        if (loaded && (typeof loaded === "object" || typeof loaded === "function") && candidates.length > 0) {
          moduleCacheRecords.push({ candidates, exportsObj: loaded });
        }
      }
    } catch {
      // Never interfere with app module loading
    }
    return loaded;
  };
}

function applyWatchlistReload({ watchlist, onHit }) {
  for (const rec of moduleCacheRecords) {
    for (const cand of rec.candidates) {
      const targets = watchlist.targetsForPackage(cand);
      if (targets.length > 0) {
        applyTargetsToExports(rec.exportsObj, targets, onHit);
      }
    }
  }
}

function uninstallCjsHook() {
  if (installed && originalLoad) {
    Module._load = originalLoad;
    originalLoad = null;
    installed = false;
  }
}

module.exports = {
  applyTargetsToExports,
  applyWatchlistReload,
  createFunctionWrapper,
  installCjsHook,
  uninstallCjsHook,
};
