"use strict";

const inspector = require("node:inspector");
const path = require("node:path");
const { fileURLToPath } = require("node:url");

/**
 * Optional low-overhead V8 coverage tracker using `inspector`
 * (`callCount: false, detailed: false`) to populate `app_functions` /
 * `functions_executed` in #53 `session` events (#56).
 */
class V8CoverageTracker {
  constructor(appRoot = process.cwd(), sensorDir = path.resolve(__dirname)) {
    this.appRoot = path.resolve(appRoot);
    this.sensorDir = path.resolve(sensorDir);
    this._session = null;
    this._enabled = false;
  }

  start() {
    if (this._enabled) return;
    try {
      const s = new inspector.Session();
      s.connect();
      s.post("Profiler.enable");
      s.post("Profiler.startPreciseCoverage", { callCount: false, detailed: false });
      this._session = s;
      this._enabled = true;
    } catch {
      this.stop();
    }
  }

  _isAppUrl(rawUrl) {
    if (!rawUrl || !rawUrl.startsWith("file://")) return false;
    let filePath;
    try {
      filePath = path.resolve(fileURLToPath(rawUrl));
    } catch {
      return false;
    }
    if (filePath.includes(`${path.sep}node_modules${path.sep}`)) return false;
    if (filePath.startsWith(this.sensorDir)) return false;
    return filePath.startsWith(this.appRoot);
  }

  collect() {
    if (!this._enabled || !this._session) return { app_functions: null, functions_executed: null };
    let totalFuncs = 0;
    let executedFuncs = 0;
    try {
      this._session.post("Profiler.takePreciseCoverage", (err, res) => {
        if (err || !res || !Array.isArray(res.result)) return;
        for (const script of res.result) {
          if (!this._isAppUrl(script.url) || !Array.isArray(script.functions)) continue;
          for (const fn of script.functions) {
            totalFuncs += 1;
            if (Array.isArray(fn.ranges) && fn.ranges.some((r) => r.count > 0)) {
              executedFuncs += 1;
            }
          }
        }
      });
    } catch {
      return { app_functions: null, functions_executed: null };
    }
    if (totalFuncs === 0) return { app_functions: null, functions_executed: null };
    return { app_functions: totalFuncs, functions_executed: executedFuncs };
  }

  stop() {
    if (this._session) {
      try {
        this._session.post("Profiler.stopPreciseCoverage");
        this._session.post("Profiler.disable");
        this._session.disconnect();
      } catch {
        // Ignore teardown failures
      }
    }
    this._session = null;
    this._enabled = false;
  }
}

module.exports = { V8CoverageTracker };
