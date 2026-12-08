/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { Pool } from "pg";
import { config } from "./config";
import { logger } from "./logger";

export interface DatabaseConfig {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  max: number;
  idleTimeoutMillis: number;
  connectionTimeoutMillis: number;
  ssl?: boolean | { rejectUnauthorized: boolean };
}

function parseDatabaseUrl(url: string): DatabaseConfig {
  try {
    const parsed = new URL(url);
    const sslMode = parsed.searchParams.get("sslmode");
    const isRemote = parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1" && parsed.hostname !== "postgres";
    const useSsl = sslMode === "require" || sslMode === "verify-full" || (config.NODE_ENV === "production" && isRemote);
    return {
      host: parsed.hostname || "localhost",
      port: parseInt(parsed.port || "5432", 10),
      database: parsed.pathname.replace(/^\//, ""),
      user: decodeURIComponent(parsed.username || "postgres"),
      password: decodeURIComponent(parsed.password || ""),
      max: 20,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
      ...(useSsl ? { ssl: { rejectUnauthorized: false } } : {}),
    };
  } catch {
    return {
      host: "localhost",
      port: 5432,
      database: "soc_copilot",
      user: "soc_copilot",
      password: "soc_copilot_secure_2026",
      max: 20,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
    };
  }
}

const dbConfig = parseDatabaseUrl(config.DATABASE_URL || "");

export const pool = new Pool({
  host: dbConfig.host,
  port: dbConfig.port,
  database: dbConfig.database,
  user: dbConfig.user,
  password: dbConfig.password,
  max: dbConfig.max,
  idleTimeoutMillis: dbConfig.idleTimeoutMillis,
  connectionTimeoutMillis: dbConfig.connectionTimeoutMillis,
  ...(dbConfig.ssl ? { ssl: dbConfig.ssl } : {}),
});

pool.on("error", (err) => {
  logger.error("DATABASE", "Unexpected PostgreSQL client error", { error: err.message });
});

pool.on("connect", () => {
  logger.info("DATABASE", "New PostgreSQL connection established", {
    host: dbConfig.host,
    database: dbConfig.database,
  });
});

export async function query(text: string, params?: any[]): Promise<any> {
  const start = Date.now();
  try {
    const result = await pool.query(text, params);
    const duration = Date.now() - start;
    logger.debug("DATABASE", `Query executed in ${duration}ms`, { query: text.substring(0, 100) });
    return result;
  } catch (error: any) {
    logger.error("DATABASE", "Query failed", { error: error.message, query: text.substring(0, 100) });
    throw error;
  }
}

export async function getClient() {
  return pool.connect();
}

export async function initDatabase(): Promise<void> {
  try {
    const client = await pool.connect();
    try {
      await client.query("SELECT 1");
      logger.info("DATABASE", "PostgreSQL connection pool initialized successfully");
    } finally {
      client.release();
    }
  } catch (error: any) {
    logger.warn("DATABASE", "PostgreSQL not available, falling back to in-memory store", {
      error: error.message,
    });
  }
}
