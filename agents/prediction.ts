/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GraphNode, IncidentState } from "./graph";
import { logger } from "../backend/logger";
import { PredictionEntry } from "./state";
import { queryAIEngine } from "../backend/ai_engine";
import { extractJsonArray } from "./ai_helpers";

export const ThreatPredictionAgent: GraphNode = {
  name: "Threat_Prediction",
  execute: async (state: IncidentState): Promise<Partial<IncidentState>> => {
    logger.info("THREAT_PREDICTION_AGENT", `Calculating threat prediction vectors for incident: ${state.id}`);

    let predictions: PredictionEntry[] = [];

    try {
      const prompt = `Analyze this cyber incident and predict the attacker's likely next tactical maneuvers. Consider persistence, lateral movement, credential access, and impact vectors (e.g. ransomware deployment).
      
      Incident title: ${state.title}
      Chronology / Timeline: ${JSON.stringify(state.timeline)}
      MITRE Mappings: ${JSON.stringify(state.mitreMappings)}
      
      Return a JSON array of predictions.
      You MUST return a valid JSON array containing objects with the following keys:
      - "action" (string description of the predicted adversarial maneuver)
      - "probability" (float probability 0.0 to 1.0)
      - "mitreTactic" (string MITRE Tactic name/ID)
      - "reasoning" (string describing how this probability was derived)
      - "preventionSigmaQuery" (optional string representation of defensive query suggestions)`;

      const systemInstruction = `You are an advanced Threat Forecasting intelligence system. Respond only in valid JSON format.`;

      const responseText = await queryAIEngine(prompt, systemInstruction, true);
      if (responseText) {
        const parsed = extractJsonArray<PredictionEntry>(responseText);
        if (parsed) {
          predictions = parsed;
        } else {
          logger.warn("THREAT_PREDICTION_AGENT", "AI response contained no usable array. Using deterministic fallback.");
        }
      }
    } catch (err: any) {
      logger.error("THREAT_PREDICTION_AGENT", `AI threat prediction failed: ${err.message}`);
    }

    if (predictions.length === 0) {
      predictions = [
        {
          action: "Attacker attempts local credential dumping from LSASS via Procdump or Mimikatz.",
          probability: 0.85,
          mitreTactic: "Credential Access (TA0006)",
          reasoning: "Following execution on a Domain Controller, gathering domain credentials/tokens is the immediate prerequisite for privilege extension.",
          preventionSigmaQuery: "title: Security credential harvesting from LSASS memory space\nstatus: active...",
        },
        {
          action: "Attacker establishes persistence via Scheduled Task creation or Registry autoruns.",
          probability: 0.78,
          mitreTactic: "Persistence (TA0003)",
          reasoning: "To prevent loss of initial foothold, the payload will register standard background scheduling routines.",
        },
      ];
    }

    return {
      predictions,
      auditTrail: [
        ...(state.auditTrail || []),
        {
          timestamp: new Date().toISOString(),
          agent: "Threat_Prediction",
          action: "PREDICT_THREATS",
          details: `Predicted ${predictions.length} high-probability next actions for the threat actor with corresponding protection parameters.`,
        },
      ],
    };
  },
};
