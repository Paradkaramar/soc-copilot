/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from "crypto";
import dotenv from "dotenv";
import { logger } from "./logger";

// Load environment variables
dotenv.config();

export interface ServerConfig {
  PORT: number;
  HOST: string;
  NODE_ENV: string;
  GEMINI_API_KEY: string | undefined;
  GROK_API_KEY: string;
  ALIENVAULT_OTX_API_KEY: string | undefined;
  ABUSEIPDB_API_KEY: string | undefined;
  IPINFO_API_KEY: string | undefined;
  VIRUSTOTAL_API_KEY: string | undefined;
  URLSCAN_API_KEY: string | undefined;
  JWT_SECRET: string;
  JWT_EXPIRES_IN: string;
  RATE_LIMIT_MAX: number;
  RATE_LIMIT_WINDOW_MS: number;
  DATABASE_URL: string | undefined;
  ALLOWED_ORIGINS: string[];
}

const getEnv = (key: string, defaultValue: string): string => {
  return process.env[key] || defaultValue;
};

const getEnvNumber = (key: string, defaultValue: number): number => {
  const val = process.env[key];
  if (!val) return defaultValue;
  const parsed = parseInt(val, 10);
  return isNaN(parsed) ? defaultValue : parsed;
};

const rawNodeEnv = (process.env.NODE_ENV || "").trim().toLowerCase();
const isRenderEnv = process.env.RENDER === "true" || Boolean(process.env.RENDER_EXTERNAL_HOSTNAME);
const nodeEnv = rawNodeEnv || (isRenderEnv ? "production" : "development");
const rawJwtSecret = process.env.JWT_SECRET?.trim();
const INSECURE_DEFAULTS = new Set([
  "soc-copilot-fallback-super-secret-key-2026",
  "soc-copilot-production-jwt-secret-2026",
  "changeme",
  "secret",
]);

if (nodeEnv === "production") {
  if (!rawJwtSecret || rawJwtSecret.length < 32 || INSECURE_DEFAULTS.has(rawJwtSecret)) {
    throw new Error(
      "FATAL: JWT_SECRET must be set to a strong, unique secret (at least 32 characters) in production."
    );
  }
}

const resolvedJwtSecret =
  rawJwtSecret && !INSECURE_DEFAULTS.has(rawJwtSecret)
    ? rawJwtSecret
    : crypto.randomBytes(32).toString("hex");

if (!rawJwtSecret && nodeEnv !== "production") {
  logger.warn(
    "CONFIG",
    "JWT_SECRET not set in development; generated an ephemeral session secret for this process."
  );
}

// Validate critical variables
if (!process.env.GEMINI_API_KEY) {
  logger.warn(
    "CONFIG",
    "GEMINI_API_KEY is not defined in process.env. Server-side AI features will not function."
  );
}

export const config: ServerConfig = {
  PORT: getEnvNumber("PORT", 3000),
  HOST: getEnv("HOST", "0.0.0.0"),
  NODE_ENV: nodeEnv,
  GEMINI_API_KEY: process.env.GEMINI_API_KEY,
  GROK_API_KEY: process.env.GROK_API_KEY ?? "",
  ALIENVAULT_OTX_API_KEY: process.env.ALIENVAULT_OTX_API_KEY,
  ABUSEIPDB_API_KEY: process.env.ABUSEIPDB_API_KEY,
  IPINFO_API_KEY: process.env.IPINFO_API_KEY,
  VIRUSTOTAL_API_KEY: process.env.VIRUSTOTAL_API_KEY,
  URLSCAN_API_KEY: process.env.URLSCAN_API_KEY,
  DATABASE_URL: process.env.DATABASE_URL,
  JWT_SECRET: resolvedJwtSecret,
  JWT_EXPIRES_IN: getEnv("JWT_EXPIRES_IN", "1h"),
  RATE_LIMIT_MAX: getEnvNumber("RATE_LIMIT_MAX", 500), // Max 500 requests per window
  RATE_LIMIT_WINDOW_MS: getEnvNumber("RATE_LIMIT_WINDOW_MS", 15 * 60 * 1000), // 15 mins
  ALLOWED_ORIGINS: (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean),
};

logger.info("CONFIG", "Configuration loaded successfully", {
  NODE_ENV: config.NODE_ENV,
  PORT: config.PORT,
  HOST: config.HOST,
  JWT_EXPIRES_IN: config.JWT_EXPIRES_IN,
  HAS_GEMINI_KEY: !!config.GEMINI_API_KEY,
  HAS_GROK_KEY: !!config.GROK_API_KEY,
  HAS_VIRUSTOTAL_KEY: !!config.VIRUSTOTAL_API_KEY,
  HAS_ABUSEIPDB_KEY: !!config.ABUSEIPDB_API_KEY,
  HAS_IPINFO_KEY: !!config.IPINFO_API_KEY,
  HAS_URLSCAN_KEY: !!config.URLSCAN_API_KEY,
  HAS_ALIENVAULT_KEY: !!config.ALIENVAULT_OTX_API_KEY,
});

