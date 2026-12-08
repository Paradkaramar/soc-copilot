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

  // Restrictive CORS: in production only allow configured ALLOWED_ORIGINS (same-origin requests don't need CORS)
  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) return callback(null, true);
        if (config.NODE_ENV !== "production") {
          return callback(null, true);
        }
        if (config.ALLOWED_ORIGINS.includes(origin)) {
          return callback(null, true);
        }
        return callback(new Error("CORS policy: origin not allowed"));
      },
      credentials: true,
    })
  );

  // Mount Secure API endpoints (with modular rate-limiting)
  app.use("/api", rateLimiter, apiRouter);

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
    logger.info("SERVER", "Mounting Production Static Assets serving layer");
    const distPath = path.resolve(appRoot, "dist");
    const indexPath = path.join(distPath, "index.html");
    if (!fs.existsSync(indexPath)) {
      throw new Error(`Production frontend build not found at ${indexPath}. Run 'npm run build' first.`);
    }
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      if (req.path.startsWith("/api")) {
        return res.status(404).json({ error: "API endpoint not found" });
      }
      res.sendFile(indexPath);
    });
  }

  app.listen(config.PORT, "0.0.0.0", () => {
    logger.info("SERVER", `SOC Copilot Full Stack server listening on http://0.0.0.0:${config.PORT}`);
  });
}

startServer().catch((err) => {
  logger.error("SERVER", "Failed to bootstrap server core system", { error: err.message });
  process.exit(1);
});
