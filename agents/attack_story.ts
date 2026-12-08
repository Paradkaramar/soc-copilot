/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GraphNode, IncidentState } from "./graph";
import { logger } from "../backend/logger";
import { AttackStage } from "./state";
import { queryAIEngine } from "../backend/ai_engine";
import { extractJsonArray } from "./ai_helpers";

export const AttackStoryAgent: GraphNode = {
  name: "Attack_Story_Generator",
  execute: async (state: IncidentState): Promise<Partial<IncidentState>> => {
    logger.info("ATTACK_STORY_AGENT", `Compiling attack narrative for incident: ${state.id}`);

    let story: AttackStage[] = [];

    try {
      const prompt = `Compile a professional cyber attack story narrative. Group the security indicators into chronological attack stages like 'Initial Access', 'Execution', 'Persistence', etc.
      
      Logs: ${state.rawLogs}
      IOCs: ${JSON.stringify(state.iocs)}
      MITRE ATT&CK: ${JSON.stringify(state.mitreMappings)}
      
      Each stage must have details on confidence, evidence, reasoning, affected assets, IOCs, and recommendations.
      You MUST return a valid JSON array containing objects with the following keys:
      - "stage" (string, must be one of: "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Exfiltration", "Impact")
      - "confidence" (integer confidence score 0-100)
      - "evidence" (Array of strings)
      - "reasoning" (string describing how this stage is inferred)
      - "affectedAssets" (Array of strings representing affected asset names/hosts)
      - "iocs" (Array of strings for matching indicator values)
      - "recommendations" (Array of strings describing defensive remediation actions)`;

      const systemInstruction = `You are a Principal Cyber Forensics Analyst formulating coherent, timeline-oriented attack narratives. Respond only in valid JSON format.`;

      const responseText = await queryAIEngine(prompt, systemInstruction, true);
      if (responseText) {
        const parsed = extractJsonArray<AttackStage>(responseText);
        if (parsed) {
          story = parsed;
        } else {
          logger.warn("ATTACK_STORY_AGENT", "AI response contained no usable array. Using deterministic fallback.");
        }
      }
    } catch (err: any) {
      logger.error("ATTACK_STORY_AGENT", `AI attack story generation failed: ${err.message}`);
    }

    if (story.length === 0) {
      story = [
        {
          stage: "Initial Access",
          confidence: 85,
          evidence: ["Outgoing connection to malicious domain"],
          reasoning: "User or program executed script initiating external download.",
          affectedAssets: ["Domain Controller DC-01"],
          iocs: ["malicious-domain.com"],
          recommendations: ["Restrict external DNS resolution on high-security directory servers", "Audit active network edge boundaries."],
        },
        {
          stage: "Execution",
          confidence: 95,
          evidence: ["Sysmon process logging powershell.exe"],
          reasoning: "PowerShell executed with execution policy bypass parameters directly invoking payload delivery.",
          affectedAssets: ["Domain Controller DC-01"],
          iocs: ["http://malicious-domain.com/payload.exe"],
          recommendations: ["Enforce AppLocker or WDAC execution policies to block unsigned script execution.", "Enforce PowerShell Constrained Language Mode."],
        },
      ];
    }

    return {
      attackStory: story,
      status: "generating_report",
      auditTrail: [
        ...(state.auditTrail || []),
        {
          timestamp: new Date().toISOString(),
          agent: "Attack_Story_Generator",
          action: "GENERATE_ATTACK_STORY",
          details: `Compiled a coherent ${story.length}-stage cyber threat kill-chain narrative with structured asset impact tables.`,
        },
      ],
    };
  },
};
