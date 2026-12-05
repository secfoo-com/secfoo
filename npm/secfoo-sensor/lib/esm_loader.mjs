import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SELF_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROBE_URL = pathToFileURL(path.join(SELF_DIR, "probe.js")).href;

let watchedPackages = null;

function loadWatchedPackages() {
  if (process.env.SECFOO_SENSOR !== "1") return new Map();
  if (watchedPackages !== null) return watchedPackages;
  const map = new Map();
  const wlPath = process.env.SECFOO_WATCHLIST;
  if (!wlPath) {
    watchedPackages = map;
    return map;
  }
  try {
    const doc = JSON.parse(fs.readFileSync(wlPath, "utf-8"));
    for (const entry of doc.entries || []) {
      if (entry.ecosystem && entry.ecosystem !== "npm") continue;
      for (const sym of entry.symbols || []) {
        const idx = String(sym).indexOf("#");
        if (idx > 0) {
          const pkg = sym.slice(0, idx);
          const mem = sym.slice(idx + 1);
          const set = map.get(pkg) || new Set();
          set.add(mem);
          map.set(pkg, set);
        }
      }
    }
  } catch {
    // Watchlist unreadable; stay passive
  }
  watchedPackages = map;
  return map;
}

function findMatchingPkg(urlStr) {
  if (!urlStr.startsWith("file://")) return null;
  const map = loadWatchedPackages();
  if (map.size === 0) return null;
  let fsPath;
  try {
    fsPath = fileURLToPath(urlStr);
  } catch {
    return null;
  }
  let dir = path.dirname(fsPath);
  for (let i = 0; i < 6; i += 1) {
    const pj = path.join(dir, "package.json");
    if (fs.existsSync(pj)) {
      try {
        const meta = JSON.parse(fs.readFileSync(pj, "utf-8"));
        if (meta && meta.name && map.has(meta.name)) return meta.name;
      } catch {
        break;
      }
      break;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  const stem = path.basename(fsPath, path.extname(fsPath));
  if (map.has(stem)) return stem;
  return null;
}

function extractNamedExports(src) {
  const names = new Set();
  let hasDefault = false;
  // Strip single-line and block comments cleanly enough for ESM export declarations.
  const clean = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  for (const m of clean.matchAll(/^\s*export\s+(?:async\s+)?function\s*\*?\s+([A-Za-z_$][\w$]*)/gm)) {
    names.add(m[1]);
  }
  for (const m of clean.matchAll(/^\s*export\s+class\s+([A-Za-z_$][\w$]*)/gm)) {
    names.add(m[1]);
  }
  for (const m of clean.matchAll(/^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)/gm)) {
    names.add(m[1]);
  }
  for (const m of clean.matchAll(/^\s*export\s*\{([^}]+)\}/gm)) {
    for (const part of m[1].split(",")) {
      const asMatch = part.trim().split(/\s+as\s+/);
      const exported = (asMatch[1] || asMatch[0] || "").trim();
      if (exported === "default") hasDefault = true;
      else if (exported) names.add(exported);
    }
  }
  if (/^\s*export\s+default\b/m.test(clean)) hasDefault = true;
  return { names: Array.from(names), hasDefault };
}

export async function load(url, context, nextLoad) {
  if (process.env.SECFOO_SENSOR !== "1") return nextLoad(url, context);
  const parsed = new URL(url);
  if (parsed.searchParams.get("__secfoo_raw") === "1") {
    parsed.searchParams.delete("__secfoo_raw");
    return nextLoad(parsed.href, context);
  }
  const pkgName = findMatchingPkg(url);
  if (!pkgName || url === PROBE_URL || url.startsWith(pathToFileURL(SELF_DIR).href)) {
    return nextLoad(url, context);
  }
  const result = await nextLoad(url, context);
  if (result.format !== "module" || !result.source) return result;
  const srcText = typeof result.source === "string" ? result.source : Buffer.from(result.source).toString("utf-8");
  const { names, hasDefault } = extractNamedExports(srcText);
  if (names.length === 0 && !hasDefault) return result;

  const rawUrl = new URL(url);
  rawUrl.searchParams.set("__secfoo_raw", "1");

  const lines = [
    `import * as _raw from ${JSON.stringify(rawUrl.href)};`,
    `import { createRequire } from "node:module";`,
    `const _req = createRequire(import.meta.url);`,
    `const { wrapNamespaceExport } = _req(${JSON.stringify(path.join(SELF_DIR, "probe.js"))});`,
  ];
  for (const name of names) {
    lines.push(
      `export const ${name} = wrapNamespaceExport(${JSON.stringify(pkgName)}, ${JSON.stringify(name)}, _raw[${JSON.stringify(name)}], ${JSON.stringify(url)});`,
    );
  }
  if (hasDefault) {
    lines.push(
      `const _def = wrapNamespaceExport(${JSON.stringify(pkgName)}, "default", _raw.default, ${JSON.stringify(url)});`,
      `export default _def;`,
    );
  }
  return {
    format: "module",
    shortCircuit: true,
    source: lines.join("\n") + "\n",
  };
}
