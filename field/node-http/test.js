"use strict";

const assert = require("node:assert/strict");
const vulnLib = require("vuln-lib");

assert.equal(vulnLib.unsafeEvalHelper("test"), "evaluated:test");
process.stdout.write("node-http test passed\n");
