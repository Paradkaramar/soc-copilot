/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { socGraph } from "./graph";
import { SupervisorAgent } from "./supervisor";
import { TriageAgent } from "./triage";
import { IOCEnrichmentAgent } from "./ioc_enrichment";
import { MITREMapperAgent } from "./mitre_mapper";
import { InvestigationAgent } from "./investigation";
import { AttackStoryAgent } from "./attack_story";
import { ThreatPredictionAgent } from "./prediction";
import { PurpleTeamAgent } from "./purple_team";
import { ReportingAgent } from "./reporting";

// Register all Multi-Agent pipeline nodes
socGraph.registerNode(SupervisorAgent);
socGraph.registerNode(TriageAgent);
socGraph.registerNode(IOCEnrichmentAgent);
socGraph.registerNode(MITREMapperAgent);
socGraph.registerNode(InvestigationAgent);
socGraph.registerNode(AttackStoryAgent);
socGraph.registerNode(ThreatPredictionAgent);
socGraph.registerNode(PurpleTeamAgent);
socGraph.registerNode(ReportingAgent);

// Establish the directional edges
socGraph.addEdge("Supervisor", "Triage");
socGraph.addEdge("Triage", "Supervisor");

socGraph.addEdge("Supervisor", "IOC_Enrichment");
socGraph.addEdge("IOC_Enrichment", "Supervisor");

socGraph.addEdge("Supervisor", "MITRE_Mapper");
socGraph.addEdge("MITRE_Mapper", "Supervisor");

socGraph.addEdge("Supervisor", "Investigation_Agent");
socGraph.addEdge("Investigation_Agent", "Supervisor");

socGraph.addEdge("Supervisor", "Attack_Story_Generator");
socGraph.addEdge("Attack_Story_Generator", "Supervisor");

socGraph.addEdge("Supervisor", "Threat_Prediction");
socGraph.addEdge("Threat_Prediction", "Supervisor");

socGraph.addEdge("Supervisor", "Purple_Team");
socGraph.addEdge("Purple_Team", "Supervisor");

socGraph.addEdge("Supervisor", "Reporting");
socGraph.addEdge("Reporting", "Supervisor");

export { socGraph };
export type { IncidentState, IOCEntry, MITREMapping, AttackStage, PredictionEntry, DetectionRule } from "./state";
export { rateLimiter, apiRouter } from "../backend/api";
