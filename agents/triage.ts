/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GraphNode, IncidentState } from "./graph";
import { logger } from "../backend/logger";
import { queryAIEngine } from "../backend/ai_engine";

export const TriageAgent: GraphNode = {
  name: "Triage",
  execute: async (state: IncidentState): Promise<Partial<IncidentState>> => {
    logger.info("TRIAGE_AGENT", `Triaging security incident: ${state.id}`);

    let severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" = "MEDIUM";
    let isFalsePositive = false;
    let businessImpact = "Triage underway. Medium risk suspected.";
    let assetCriticality = "Medium";
    let reasoning = "Manual fallback applied.";

    // Preserve the deterministic, file-based risk score computed during incident
    // creation (from severity, malicious IOC reputation, and detection count).
    // The Triage agent must NOT override it with a generic AI/default value,
    // otherwise every uploaded file converges to the same score.
    const riskScore = state.riskScore;

    try {
      const prompt = `Analyze the following raw log or incident title and perform enterprise triage assessment.
      
      Incident Title: ${state.title}
      Raw Incident Logs: ${state.rawLogs}
      
      Provide a structured triage assessment. You MUST return a valid JSON object with the following keys:
      - "severity" (must be one of: "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
      - "isFalsePositive" (boolean)
      - "businessImpact" (string description of the business impact)
      - "assetCriticality" (string)
      - "reasoning" (string explaining your classification reasoning)`;

      const systemInstruction = `You are an elite, highly experienced Tier-3 security triage analyst. Respond only in valid JSON format.`;

      const responseText = await queryAIEngine(prompt, systemInstruction, true);
      if (responseText) {
        const parsed = JSON.parse(responseText.trim());
        if (parsed.severity) severity = parsed.severity;
        if (parsed.isFalsePositive !== undefined) isFalsePositive = parsed.isFalsePositive;
        if (parsed.businessImpact) businessImpact = parsed.businessImpact;
        if (parsed.assetCriticality) assetCriticality = parsed.assetCriticality;
        if (parsed.reasoning) reasoning = parsed.reasoning;
      }
    } catch (err: any) {
      logger.error("TRIAGE_AGENT", `Triage AI execution failed: ${err.message}`);
    }

    return {
      riskScore,
      status: "triaging",
      triageDetails: {
        severity,
        deduplicated: true,
        isFalsePositive,
        businessImpact,
        assetCriticality,
        reasoning,
      },
      auditTrail: [
        ...(state.auditTrail || []),
        {
          timestamp: new Date().toISOString(),
          agent: "Triage",
          action: "TRIAGE_INCIDENT",
          details: `Triage complete. Retained deterministic Risk Score: ${riskScore} (${severity}). False Positive: ${isFalsePositive}. Reasoning: ${reasoning}`,
        },
      ],
    };
  },
};
