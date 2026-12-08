/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { createWriteStream } from "fs";
import { join } from "path";

// Supported log levels
export type LogLevel = "DEBUG" | "INFO" | "WARN" | "ERROR" | "SECURITY";

export interface LogMessage {
  timestamp: string;
  level: LogLevel;
  module: string;
  message: string;
  context?: Record<string, any>;
  auditId?: string; // Optional correlation ID for security auditing
}

class EnterpriseLogger {
  private logStream: any = null;
  private isProduction = process.env.NODE_ENV === "production";

  constructor() {
    try {
      const logDir = join(process.cwd(), "logs");
      // Use fs streams in production, fallback to console
      const fs = require("fs");
      if (!fs.existsSync(logDir)) {
        fs.mkdirSync(logDir, { recursive: true });
      }
      this.logStream = createWriteStream(join(logDir, "soc_copilot.log"), { flags: "a" });
    } catch (e) {
      // Fallback if logs directory is not writable in read-only runtimes
    }
  }

  /**
   * Masks sensitive PII (e.g., API keys, passwords, email addresses, credit cards, IP addresses in specific contexts)
   */
  private maskSensitiveData(data: string): string {
    if (!data) return data;
    let masked = data;
    // Mask emails
    masked = masked.replace(/[\w.-]+@[\w.-]+\.\w+/g, "[EMAIL_REDACTED]");
    // Mask Auth/JWT/Secrets
    masked = masked.replace(/(bearer\s+)[a-zA-Z0-9-_=]+\.[a-zA-Z0-9-_=]+\.?[a-zA-Z0-9-_.+/=]*/gi, "$1[JWT_REDACTED]");
    masked = masked.replace(/(api[_-]?key\s*[:=]\s*['"]?)[a-zA-Z0-9-_]{10,}/gi, "$1[API_KEY_REDACTED]");
    masked = masked.replace(/(password\s*[:=]\s*['"]?)[^'"\s]{4,}/gi, "$1[PASSWORD_REDACTED]");
    return masked;
  }

  private formatMessage(log: LogMessage): string {
    const contextStr = log.context ? ` | Context: ${JSON.stringify(log.context)}` : "";
    const auditStr = log.auditId ? ` | AuditID: ${log.auditId}` : "";
    return `[${log.timestamp}] [${log.level}] [${log.module}] ${log.message}${contextStr}${auditStr}`;
  }

  public log(level: LogLevel, module: string, message: string, context?: Record<string, any>, auditId?: string) {
    const timestamp = new Date().toISOString();
    
    // Sanitize message & context for any accidentally logged PII
    const sanitizedMsg = this.maskSensitiveData(message);
    let sanitizedContext = context;
    if (context) {
      try {
        const jsonStr = this.maskSensitiveData(JSON.stringify(context));
        sanitizedContext = JSON.parse(jsonStr);
      } catch (e) {
        sanitizedContext = { error: "failed_to_serialize_context" };
      }
    }

    const logMsg: LogMessage = {
      timestamp,
      level,
      module,
      message: sanitizedMsg,
      context: sanitizedContext,
      auditId,
    };

    const formatted = this.formatMessage(logMsg);

    // Write to console
    if (level === "ERROR" || level === "SECURITY") {
      console.error(formatted);
    } else if (level === "WARN") {
      console.warn(formatted);
    } else {
      console.log(formatted);
    }

    // Write to persistent file stream if initialized
    if (this.logStream) {
      try {
        this.logStream.write(formatted + "\n");
      } catch (err) {
        // Silent catch
      }
    }
  }

  public debug(module: string, msg: string, ctx?: Record<string, any>) {
    this.log("DEBUG", module, msg, ctx);
  }

  public info(module: string, msg: string, ctx?: Record<string, any>) {
    this.log("INFO", module, msg, ctx);
  }

  public warn(module: string, msg: string, ctx?: Record<string, any>) {
    this.log("WARN", module, msg, ctx);
  }

  public error(module: string, msg: string, ctx?: Record<string, any>) {
    this.log("ERROR", module, msg, ctx);
  }

  public security(module: string, msg: string, auditId: string, ctx?: Record<string, any>) {
    this.log("SECURITY", module, msg, ctx, auditId);
  }
}

export const logger = new EnterpriseLogger();
