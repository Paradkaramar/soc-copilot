/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Definition of the shared multi-agent state, mirroring LangGraph State.
 * This structure tracks all intermediate reasoning, evidence, artifacts, and decisions.
 */

export interface IOCEntry {
  type: "IP" | "Hash" | "Domain" | "URL" | "Registry" | "Process" | "Command";
  value: string;
  source: string;
  reputation?: "malicious" | "suspicious" | "clean" | "unknown";
  enrichmentData?: Record<string, any>;
  findings?: string;
}

export interface MITREMapping {
  tactic: string;
  technique: string;
  subtechnique?: string;
  evidence: string;
  confidence: number; // 0 to 100
}

export interface AttackStage {
  stage: "Initial Access" | "Execution" | "Persistence" | "Privilege Escalation" | "Defense Evasion" | "Credential Access" | "Discovery" | "Lateral Movement" | "Collection" | "Exfiltration" | "Impact";
  confidence: number;
  evidence: string[];
  reasoning: string;
  affectedAssets: string[];
  iocs: string[];
  recommendations: string[];
}

export interface PredictionEntry {
  action: string;
  probability: number; // 0.0 to 1.0
  mitreTactic: string;
  reasoning: string;
  preventionSigmaQuery?: string;
}

export interface DetectionRule {
  type: "Sigma" | "YARA" | "KQL" | "Splunk" | "Elastic" | "Suricata";
  name: string;
  content: string;
  description: string;
}

export interface IncidentState {
  id: string;
  title: string;
  description: string;
  rawLogs: string;
  status: "new" | "triaging" | "enriching" | "investigating" | "generating_report" | "completed" | "waiting_approval";
  currentAgent: string;
  logsAnalyzed: number;
  riskScore: number; // 0-100
  confidenceScore: number; // 0-100
  autoMode?: boolean; // If true, pipeline runs without human intervention
  
  // Accumulated data from each Agent in the graph
  triageDetails?: {
    severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
    deduplicated: boolean;
    isFalsePositive: boolean;
    businessImpact: string;
    assetCriticality: string;
    reasoning: string;
  };
  
  iocs: IOCEntry[];
  mitreMappings: MITREMapping[];
  hypotheses: {
    statement: string;
    status: "active" | "validated" | "rejected";
    evidence: string[];
    reasoning: string;
  }[];
  timeline: {
    timestamp: string;
    event: string;
    severity: string;
    source: string;
    details: string;
  }[];
  
  attackStory?: AttackStage[];
  predictions?: PredictionEntry[];
  detectionRules?: DetectionRule[];
  
  // Human approval controls
  approvalsRequired: string[]; // List of critical actions requiring approval
  approvalsGranted: Record<string, { approved: boolean; analyst: string; timestamp: string }>;
  
  auditTrail: {
    timestamp: string;
    agent: string;
    action: string;
    details: string;
  }[];
}
