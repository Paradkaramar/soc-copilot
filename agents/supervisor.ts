/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GraphNode, IncidentState } from "./graph";
import { logger } from "../backend/logger";
import { queryAIEngine } from "../backend/ai_engine";

export const SupervisorAgent: GraphNode = {
  name: "Supervisor",
  execute: async (state: IncidentState): Promise<Partial<IncidentState>> => {
    logger.info("SUPERVISOR_AGENT", `Supervisor Routing Incident: ${state.id}`, { status: state.status });

    // Ensure we handle basic orchestration transitions
    let nextAgent = "Supervisor";
    let nextStatus = state.status;

    // Define multi-stage agent pipeline sequencing.
    // Routing is progressive: the Supervisor inspects the accumulated agent state
    // and routes to whichever agent still has work to do, so no pipeline stage is
    // skipped and `status` only becomes "completed" once the Reporting agent runs.
    if (state.status === "new") {
      nextAgent = "Triage";
      nextStatus = "triaging";
    } else if (state.status === "triaging") {
      nextAgent = "IOC_Enrichment";
      nextStatus = "enriching";
    } else if (state.status === "enriching") {
      nextAgent = "MITRE_Mapper";
      nextStatus = "investigating";
    } else if (state.status === "investigating") {
      // Prompt human confirmation if an autonomous investigation action requires approval
      // Skip approval gate if autoMode is enabled
      const actionReqApproval = "run_advanced_pcap_scan";
      const isApproved = state.approvalsGranted?.[actionReqApproval]?.approved;
      const isAutoMode = state.autoMode === true;

      if (!isApproved && !state.approvalsRequired.includes(actionReqApproval) && !isAutoMode) {
        logger.security("SUPERVISOR_AGENT", `Critical action [${actionReqApproval}] requires human analyst approval. Holding.`, "AUDIT_APPROVAL_REQ", { id: state.id });
        return {
          status: "waiting_approval",
          approvalsRequired: [...state.approvalsRequired, actionReqApproval],
          currentAgent: "Supervisor",
        };
      }

      // Progress through the remaining investigation stages based on accumulated state
      const hasHypotheses = Array.isArray(state.hypotheses) && state.hypotheses.length > 0;
      const hasStory = Array.isArray(state.attackStory) && state.attackStory.length > 0;

      if (!hasHypotheses) {
        // Run the Investigation agent first to build hypotheses & timeline
        nextAgent = "Investigation_Agent";
        nextStatus = "investigating";
      } else if (!hasStory) {
        // Then compile the attack narrative
        nextAgent = "Attack_Story_Generator";
        nextStatus = "generating_report";
      } else {
        // Investigation and story complete → route to threat prediction
        nextAgent = "Threat_Prediction";
        nextStatus = "generating_report";
      }
    } else if (state.status === "generating_report") {
      // Step through prediction → purple team → reporting in sequence
      const hasPredictions = Array.isArray(state.predictions) && state.predictions.length > 0;
      const hasRules = Array.isArray(state.detectionRules) && state.detectionRules.length > 0;

      if (!hasPredictions) {
        nextAgent = "Threat_Prediction";
        nextStatus = "generating_report";
      } else if (!hasRules) {
        nextAgent = "Purple_Team";
        nextStatus = "generating_report";
      } else {
        // All analysis complete → final report compilation (Reporting agent sets "completed")
        nextAgent = "Reporting";
        nextStatus = "generating_report";
      }
    }

    // Call AI engine (xAI Grok primary, Gemini fallback) to audit or explain the supervisor's routing action
    let explainMsg = "Workflow routing automated by supervisor.";
    try {
      const response = await queryAIEngine(
        `Explain the reasoning for routing a security incident with status: "${state.status}" and risk score: ${state.riskScore} to the next agent node: "${nextAgent}". Keep it strictly brief and professional.`,
        "You are a SOC Supervisor AI assistant providing concise routing explanations.",
        false
      );
      if (response) {
        explainMsg = response.trim();
      }
    } catch (err: any) {
      logger.error("SUPERVISOR_AGENT", `AI routing description call failed: ${err.message}`);
    }

    return {
      status: nextStatus,
      currentAgent: nextAgent,
      auditTrail: [
        ...(state.auditTrail || []),
        {
          timestamp: new Date().toISOString(),
          agent: "Supervisor",
          action: "ROUTE_WORKFLOW",
          details: `Routed from ${state.currentAgent || "Start"} to ${nextAgent}. AI Reasoning: ${explainMsg}`,
        },
      ],
    };
  },
};
