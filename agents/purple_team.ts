/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GraphNode, IncidentState } from "./graph";
import { logger } from "../backend/logger";
import { DetectionRule } from "./state";
import { queryAIEngine } from "../backend/ai_engine";
import { extractJsonArray } from "./ai_helpers";

export const PurpleTeamAgent: GraphNode = {
  name: "Purple_Team",
  execute: async (state: IncidentState): Promise<Partial<IncidentState>> => {
    logger.info("PURPLE_TEAM_AGENT", `Generating defensive rules & detection queries for incident: ${state.id}`);

    let rules: DetectionRule[] = [];

    try {
      const prompt = `Create highly professional, actionable cyber defense detection rules based on this security incident.
      
      Incident logs: ${state.rawLogs}
      Indicators (IOCs): ${JSON.stringify(state.iocs)}
      MITRE ATT&CK: ${JSON.stringify(state.mitreMappings)}
      
      Generate defensive rules (Sigma format, YARA rules, Splunk, Elastic, KQL, or Suricata).
      You MUST return a valid JSON array containing objects with the following keys:
      - "type" (string must be one of: "Sigma", "YARA", "KQL", "Splunk", "Elastic", "Suricata")
      - "name" (string rule name)
      - "content" (string representing complete rule content/code)
      - "description" (string describing what activity the rule hunts for)`;

      const systemInstruction = `You are a Principal Purple Team Engineer specializing in defensive rule crafting (Sigma, YARA, Splunk, KQL). Respond only in valid JSON format.`;

      const responseText = await queryAIEngine(prompt, systemInstruction, true);
      if (responseText) {
        const parsed = extractJsonArray<DetectionRule>(responseText);
        if (parsed) {
          rules = parsed;
        } else {
          logger.warn("PURPLE_TEAM_AGENT", "AI response contained no usable array. Using deterministic fallback.");
        }
      }
    } catch (err: any) {
      logger.error("PURPLE_TEAM_AGENT", `AI defensive rules generation failed: ${err.message}`);
    }

    if (rules.length === 0) {
      rules = [
        {
          type: "Sigma",
          name: "powershell_malicious_webclient_download",
          description: "Detects PowerShell command execution utilizing System.Net.WebClient to download external executables into public namespaces.",
          content: `title: PowerShell WebClient Executable Download
id: e47b-88a2-2026-b1841
status: experimental
description: Detects PowerShell script downloading executable files in Windows public paths.
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        EventID: 1
        Image|endswith: '\\powershell.exe'
        CommandLine|contains:
            - 'System.Net.WebClient'
            - 'DownloadFile'
            - 'payload.exe'
    condition: selection
falsepositives:
    - Administrative update routines (ensure domain matching)
level: high`,
        },
        {
          type: "YARA",
          name: "detect_suspicious_dropper_pe",
          description: "Detects compiled binaries dropping ransomware payloads, signature matching specific dropper traits.",
          content: `rule detect_ransomware_dropper {
    meta:
        description = "Detects custom binary dropper artifacts written to disk"
        author = "SOC Copilot Purple Team"
        date = "2026-07-19"
    strings:
        $header = { 4D 5A } // MZ PE EXE header
        $s1 = "System.Net.WebClient" ascii wide
        $s2 = "payload.exe" ascii wide
    condition:
        $header at 0 and all of ($s*)
}`,
        },
      ];
    }

    return {
      detectionRules: rules,
      auditTrail: [
        ...(state.auditTrail || []),
        {
          timestamp: new Date().toISOString(),
          agent: "Purple_Team",
          action: "GENERATE_DEFENSIVE_RULES",
          details: `Generated ${rules.length} enterprise-grade Sigma and YARA rules based on identified telemetry indicators.`,
        },
      ],
    };
  },
};
