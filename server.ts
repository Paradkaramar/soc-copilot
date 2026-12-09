/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express from "express";
import cors from "cors";
import fs from "fs";
import path from "path";
import { config } from "./backend/config";
import { logger } from "./backend/logger";
import { apiRouter, rateLimiter } from "./backend/api";

const appRoot = process.cwd();

async function startServer() {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);

  // Baseline security headers
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    next();
  });

  // Standard full-stack request body parsing with safe size limits
  app.use(express.json({ limit: "2mb" }));
  app.use(express.urlencoded({ extended: true, limit: "2mb" }));

  // Restrictive CORS for /api: allow same-origin requests and configured ALLOWED_ORIGINS
  const apiCors = cors((req, callback) => {
    const originHeader = req.headers.origin;
    const origin = Array.isArray(originHeader) ? originHeader[0] : originHeader;
    if (!origin) {
      return callback(null, { origin: true, credentials: true });
    }
    if (config.NODE_ENV !== "production") {
      return callback(null, { origin: true, credentials: true });
    }
    try {
      const originHost = new URL(origin).host;
      const forwardedHost = req.headers["x-forwarded-host"];
      const rawHost = Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost || req.headers.host;
      const requestHost = typeof rawHost === "string" ? rawHost.split(",")[0].trim() : undefined;
      if (requestHost && originHost === requestHost) {
        return callback(null, { origin: true, credentials: true });
      }
    } catch {
      // Invalid Origin header; fall through to deny
    }
    if (config.ALLOWED_ORIGINS.includes(origin)) {
      return callback(null, { origin: true, credentials: true });
    }
    logger.warn("CORS", `Blocked cross-origin API request from ${origin}`);
    return callback(null, { origin: false });
  });

  // Mount Secure API endpoints (with CORS and modular rate-limiting)
  app.use("/api", apiCors, rateLimiter, apiRouter);

  // Serve Frontend assets based on running environment
  const isProduction = config.NODE_ENV === "production";
  if (!isProduction) {
    logger.info("SERVER", "Mounting Vite Development Middleware");
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(appRoot, "dist");
    const assetsPath = path.join(distPath, "assets");
    const indexPath = path.join(distPath, "index.html");
    if (!fs.existsSync(indexPath)) {
      throw new Error(`Production frontend build not found at ${indexPath}. Run 'npm run build' first.`);
    }
    logger.info("SERVER", "Mounting Production Static Assets serving layer", { distPath });

    // Serve hashed assets directly without SPA fallback
    app.use("/assets", express.static(assetsPath, { maxAge: "1y", immutable: true }));
    app.use("/assets", (req, res) => {
      logger.warn("STATIC_ASSET", `Missing static asset requested: ${req.originalUrl}`, { assetsPath });
      res.status(404).type("text/plain").send("Static asset not found");
    });

    // Serve remaining root static files (e.g. favicon, robots.txt)
    app.use(express.static(distPath));

    // SPA fallback only for non-API, non-asset, extensionless routes
    app.get("*", (req, res) => {
      if (req.path.startsWith("/api")) {
        return res.status(404).json({ error: "API endpoint not found" });
      }
      if (path.extname(req.path)) {
        logger.warn("STATIC_ASSET", `Missing static file requested: ${req.originalUrl}`, { distPath });
        return res.status(404).type("text/plain").send("File not found");
      }
      res.sendFile(indexPath, (err) => {
        if (err) {
          logger.error("STATIC_ASSET", `Failed to send index.html for ${req.originalUrl}`, { error: err.message });
          if (!res.headersSent) {
            res.status(500).type("text/plain").send("Failed to load application");
          }
        }
      });
    });
  }

  // Global error handler to avoid leaking stack traces
  app.use((err: any, req: express.Request, res: express.Response, _next: express.NextFunction) => {
    logger.error("SERVER", `Unhandled request error on ${req.method} ${req.originalUrl}`, { error: err?.message });
    if (!res.headersSent) {
      res.status(500).json({ error: "Internal server error" });
    }
  });

  app.listen(config.PORT, "0.0.0.0", () => {
    logger.info("SERVER", `SOC Copilot Full Stack server listening on http://0.0.0.0:${config.PORT}`);
  });
}

startServer().catch((err) => {
  logger.error("SERVER", "Failed to bootstrap server core system", { error: err.message });
  process.exit(1);
});
