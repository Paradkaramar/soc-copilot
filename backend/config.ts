/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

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
  NODE_ENV: getEnv("NODE_ENV", "development"),
  GEMINI_API_KEY: process.env.GEMINI_API_KEY,
  GROK_API_KEY: process.env.GROK_API_KEY ?? "",
  ALIENVAULT_OTX_API_KEY: process.env.ALIENVAULT_OTX_API_KEY,
  ABUSEIPDB_API_KEY: process.env.ABUSEIPDB_API_KEY,
  IPINFO_API_KEY: process.env.IPINFO_API_KEY,
  VIRUSTOTAL_API_KEY: process.env.VIRUSTOTAL_API_KEY,
  URLSCAN_API_KEY: process.env.URLSCAN_API_KEY,
  DATABASE_URL: process.env.DATABASE_URL,
  // Provide secure fallback secrets for development, with a warning
  JWT_SECRET: getEnv("JWT_SECRET", "soc-copilot-fallback-super-secret-key-2026"),
  JWT_EXPIRES_IN: getEnv("JWT_EXPIRES_IN", "1h"),
  RATE_LIMIT_MAX: getEnvNumber("RATE_LIMIT_MAX", 500), // Max 500 requests per window
  RATE_LIMIT_WINDOW_MS: getEnvNumber("RATE_LIMIT_WINDOW_MS", 15 * 60 * 1000), // 15 mins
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

