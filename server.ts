/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express from "express";
import cors from "cors";
import path from "path";
import { createServer as createViteServer } from "vite";
import { config } from "./backend/config";
import { logger } from "./backend/logger";
import { apiRouter, rateLimiter } from "./backend/api";

const appRoot = process.cwd();

async function startServer() {
  const app = express();
  
  // Standard full-stack request body parsing
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  app.use(cors());

  // Mount Secure API endpoints (with modular rate-limiting)
  app.use("/api", rateLimiter, apiRouter);

  // Serve Frontend assets based on running environment
  if (config.NODE_ENV !== "production") {
    logger.info("SERVER", "Mounting Vite Development Middleware");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    logger.info("SERVER", "Mounting Production Static Assets serving layer");
    const distPath = path.resolve(appRoot, "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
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
