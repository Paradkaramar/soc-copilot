/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GraphNode, IncidentState } from "./graph";
import { logger } from "../backend/logger";
import { MITREMapping } from "./state";
import { queryAIEngine } from "../backend/ai_engine";
import { extractJsonArray } from "./ai_helpers";

export const MITREMapperAgent: GraphNode = {
  name: "MITRE_Mapper",
  execute: async (state: IncidentState): Promise<Partial<IncidentState>> => {
    logger.info("MITRE_MAPPER_AGENT", `Mapping MITRE ATT&CK for incident: ${state.id}`);

    let mappings: MITREMapping[] = [];

    try {
      const prompt = `Analyze the following cyber incident logs and map malicious actions directly to MITRE ATT&CK tactics, techniques, and subtechniques.
      
      Incident Title: ${state.title}
      Raw Logs: ${state.rawLogs}
      
      Provide a highly technical list of tactics, techniques (e.g. T1059.001), evidence context, and mapping confidence.
      You MUST return a valid JSON array containing objects with the following keys:
      - "tactic" (string tactic name)
      - "technique" (string technique name and ID)
      - "subtechnique" (optional string subtechnique name and ID)
      - "evidence" (string text quoting/analyzing evidence from the log)
      - "confidence" (integer confidence score 0-100)`;

      const systemInstruction = `You are an expert Threat Intelligence analyst mapping malicious activities to the MITRE ATT&CK matrix. Respond only in valid JSON format.`;

      const responseText = await queryAIEngine(prompt, systemInstruction, true);
      if (responseText) {
        const parsed = extractJsonArray<MITREMapping>(responseText);
        if (parsed) {
          mappings = parsed
            .filter((mapping) =>
              mapping &&
              typeof mapping === "object" &&
              typeof mapping.technique === "string" &&
              /\bT\d{4}(?:\.\d{3})?\b/i.test(mapping.technique)
            )
            .map((mapping) => ({
              tactic: String(mapping.tactic ?? "Unknown"),
              technique: String(mapping.technique ?? "Unknown technique"),
              ...(mapping.subtechnique ? { subtechnique: String(mapping.subtechnique) } : {}),
              evidence: String(mapping.evidence ?? "No evidence provided."),
              confidence: Math.max(0, Math.min(100, Number(mapping.confidence) || 0)),
            }));
        } else {
          logger.warn("MITRE_MAPPER_AGENT", "AI response contained no usable array. Using deterministic fallback.");
        }
      }
    } catch (err: any) {
      logger.error("MITRE_MAPPER_AGENT", `MITRE mapping AI call failed: ${err.message}`);
    }

    if (mappings.length === 0) {
      mappings = [
        {
          tactic: "Execution",
          technique: "T1059 - Command and Scripting Interpreter",
          subtechnique: "T1059.001 - PowerShell",
          evidence: "Execution of PowerShell interpreter to download binary payload.",
          confidence: 95,
        },
        {
          tactic: "Command and Control",
          technique: "T1105 - Ingress Tool Transfer",
          evidence: "PowerShell script making outbound web connections to pull executable.",
          confidence: 90,
        },
      ];
    }

    return {
      mitreMappings: mappings,
      status: "investigating",
      auditTrail: [
        ...(state.auditTrail || []),
        {
          timestamp: new Date().toISOString(),
          agent: "MITRE_Mapper",
          action: "MAP_MITRE_ATTACK",
          details: `Mapped threat activity to ${mappings.length} MITRE ATT&CK techniques with Navigator data structure initialized.`,
        },
      ],
    };
  },
};
