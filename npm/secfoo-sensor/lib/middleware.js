"use strict";

const { detectAuthState, getContext, runWithRequest, sanitizeRouteTemplate } = require("./context");

function _resolveExpressAuth(req) {
  let fwAuth = null;
  if (typeof req?.isAuthenticated === "function") {
    try {
      fwAuth = Boolean(req.isAuthenticated());
    } catch {
      fwAuth = null;
    }
  } else if (req?.user && typeof req.user === "object") {
    fwAuth = true;
  }
  return detectAuthState({ frameworkAuthenticated: fwAuth, headers: req?.headers || null });
}

function _expressRouteTemplate(req) {
  // Never read req.url or req.originalUrl: only use matched req.route.path (+ mount baseUrl).
  const routePath = req?.route?.path;
  if (typeof routePath !== "string" || !routePath) return "unknown";
  const baseUrl = typeof req?.baseUrl === "string" ? req.baseUrl : "";
  const combined = baseUrl ? `${baseUrl.replace(/\/+$/, "")}/${routePath.replace(/^\/+/, "")}` : routePath;
  return sanitizeRouteTemplate(req?.method, combined);
}

function expressMiddleware(collector = null) {
  return function secfooExpressMiddleware(req, res, next) {
    return runWithRequest(
      () => {
        if (typeof res?.on === "function") {
          res.on("finish", () => {
            const ctx = getContext();
            if (collector && ctx.route && ctx.route !== "unknown") {
              collector.recordRoute(ctx.route);
            }
          });
        }
        return next();
      },
      {
        resolve: () => ({
          route: _expressRouteTemplate(req),
          auth: _resolveExpressAuth(req),
        }),
      }
    );
  };
}

function _fastifyRouteTemplate(request) {
  // Never read request.url or request.raw.url: read routeOptions.url (Fastify v4/v5) or routerPath.
  const pattern = request?.routeOptions?.url || request?.routerPath;
  const method = request?.routeOptions?.method || request?.method;
  return sanitizeRouteTemplate(typeof method === "string" ? method : null, pattern);
}

function _resolveFastifyAuth(request) {
  const fwAuth = request?.user && typeof request.user === "object" ? true : null;
  return detectAuthState({ frameworkAuthenticated: fwAuth, headers: request?.headers || null });
}

function fastifyPlugin(fastify, opts = {}, done) {
  const collector = opts.collector || null;
  fastify.addHook("onRequest", (request, _reply, hookDone) => {
    runWithRequest(() => hookDone(), {
      resolve: () => ({
        route: _fastifyRouteTemplate(request),
        auth: _resolveFastifyAuth(request),
      }),
    });
  });
  fastify.addHook("onResponse", (request, _reply, hookDone) => {
    if (collector) {
      const route = _fastifyRouteTemplate(request);
      if (route !== "unknown") collector.recordRoute(route);
    }
    hookDone();
  });
  if (typeof done === "function") done();
}

module.exports = {
  expressMiddleware,
  fastifyPlugin,
};
