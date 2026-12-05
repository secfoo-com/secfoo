"use strict";

const {
  NodeHitCollector,
  detectAuthState,
  getContext,
  runWithJob,
  runWithRequest,
  sanitizeRouteTemplate,
} = require("./lib/context");
const { expressMiddleware, fastifyPlugin } = require("./lib/middleware");
const { SensorProbe, startFromEnv } = require("./lib/probe");

// Inert unless SECFOO_SENSOR=1; safe to load via `node --require @rakfortltd/secfoo-sensor`.
startFromEnv();

module.exports = {
  NodeHitCollector,
  SensorProbe,
  detectAuthState,
  expressMiddleware,
  fastifyPlugin,
  getContext,
  runWithJob,
  runWithRequest,
  sanitizeRouteTemplate,
  startFromEnv,
};
