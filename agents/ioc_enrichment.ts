/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GraphNode, IncidentState } from "./graph";
import { logger } from "../backend/logger";
import { IOCEntry } from "./state";
import { queryAIEngine } from "../backend/ai_engine";
import { orchestrateThreatEnrichment } from "../backend/threat_intel";
import { extractIOCs as extractIOCsRegex } from "../backend/api";
import { extractJsonArray } from "./ai_helpers";

export const IOCEnrichmentAgent: GraphNode = {
  name: "IOC_Enrichment",
  execute: async (state: IncidentState): Promise<Partial<IncidentState>> => {
    logger.info("IOC_ENRICHMENT_AGENT", `Enriching IOCs for incident: ${state.id}`);

    let extractedIocs: Array<{ type: IOCEntry["type"]; value: string }> = [];

    try {
      const prompt = `Scan the following log and incident metadata, extract any Indicators of Compromise (IOCs) such as IP addresses, file hashes (MD5/SHA1/SHA256), URLs, or domain names.
      
      Log Data: ${state.rawLogs}
      Incident Title: ${state.title}
      
      Return a JSON array containing objects with keys: "type" (must be one of "IP", "Hash", "Domain", "URL") and "value" (the actual indicator string).`;

      const systemInstruction = `You are a Tier 2 SOC Analyst specializing in Indicator Extraction. Respond strictly in valid JSON format. Example output: [{"type": "IP", "value": "1.1.1.1"}]`;

      const responseText = await queryAIEngine(prompt, systemInstruction, true);
      if (responseText) {
        const parsed = extractJsonArray<{ type: IOCEntry["type"]; value: string }>(responseText);
        if (parsed) {
          extractedIocs = parsed.filter(item =>
            typeof item?.value === "string" &&
            ["IP", "Hash", "Domain", "URL"].includes(item.type as string)
          );
        }
      }
    } catch (err: any) {
      logger.error("IOC_ENRICHMENT_AGENT", `AI Indicator extraction failed: ${err.message}`);
    }

    // Fallback: derive IOCs deterministically from the actual uploaded log text
    // using the same regex engine used at incident creation. This prevents every
    // file from receiving the same hardcoded indicators when AI extraction fails.
    if (extractedIocs.length === 0) {
      extractedIocs = extractIOCsRegex(state.rawLogs);
    }

    logger.info("IOC_ENRICHMENT_AGENT", `Extracted ${extractedIocs.length} unique indicators. Commencing external threat intel scans.`);

    // Query active APIs concurrently for all extracted indicators!
    const enrichedIocs: IOCEntry[] = await Promise.all(
      extractedIocs.map(async (ioc) => {
        try {
          return await orchestrateThreatEnrichment(ioc.type, ioc.value);
        } catch (err: any) {
          logger.error("IOC_ENRICHMENT_AGENT", `Error querying enrichment for ${ioc.value}: ${err.message}`);
          return {
            type: ioc.type,
            value: ioc.value,
            source: "Local Error Capture",
            reputation: "unknown",
            findings: `Scan aborted due to local timeout or gateway error: ${err.message}`
          };
        }
      })
    );

    return {
      iocs: enrichedIocs,
      status: "enriching",
      auditTrail: [
        ...(state.auditTrail || []),
        {
          timestamp: new Date().toISOString(),
          agent: "IOC_Enrichment",
          action: "ENRICH_IOCS",
          details: `Enriched ${enrichedIocs.length} indicators with real-time VirusTotal, AbuseIPDB, IPInfo, URLScan & AlienVault telemetry.`,
        },
      ],
    };
  },
};
