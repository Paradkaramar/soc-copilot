/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { IncidentState } from "./state";
import { logger } from "../backend/logger";

export interface GraphNode {
  name: string;
  execute: (state: IncidentState) => Promise<Partial<IncidentState>>;
}

export class AgentGraph {
  private nodes: Map<string, GraphNode> = new Map();
  private edges: Map<string, string[]> = new Map();

  constructor() {
    logger.info("AGENT_GRAPH", "Initializing Multi-Agent Graph Orchestration Engine");
  }

  public registerNode(node: GraphNode) {
    this.nodes.set(node.name, node);
    logger.info("AGENT_GRAPH", `Registered Agent Node: [${node.name}]`);
  }

  /**
   * Adds a directional edge between nodes
   */
  public addEdge(from: string, to: string) {
    const existing = this.edges.get(from) || [];
    existing.push(to);
    this.edges.set(from, existing);
  }

  /**
   * Executes the next transition in the graph based on state
   */
  public async step(state: IncidentState, nextNodeName?: string): Promise<IncidentState> {
    const currentNode = nextNodeName || state.currentAgent || "Supervisor";
    const node = this.nodes.get(currentNode);

    if (!node) {
      throw new Error(`Agent Node [${currentNode}] not registered in graph`);
    }

    logger.info("AGENT_GRAPH", `Executing Agent Step: [${currentNode}]`, {
      incidentId: state.id,
      status: state.status,
    });

    // Record audit trace
    const auditEntry = {
      timestamp: new Date().toISOString(),
      agent: currentNode,
      action: "EXECUTE_NODE",
      details: `Starting step for node: ${currentNode}`,
    };

    const updatedState: IncidentState = {
      ...state,
      currentAgent: currentNode,
      auditTrail: [...(state.auditTrail || []), auditEntry],
    };

    try {
      // Execute Node
      const delta = await node.execute(updatedState);
      
      // Merge delta into state
      const nextState: IncidentState = {
        ...updatedState,
        ...delta,
        auditTrail: [
          ...updatedState.auditTrail,
          {
            timestamp: new Date().toISOString(),
            agent: currentNode,
            action: "STEP_COMPLETED",
            details: `Completed step for node: ${currentNode}. Status is now: ${delta.status || updatedState.status}`,
          },
        ],
      };

      // Handle conditional edge logic or sequential routing
      if (currentNode === "Supervisor") {
        // Supervisor routes based on the logic inside Supervisor itself
        logger.info("AGENT_GRAPH", `Supervisor completed execution, routed next node to: ${nextState.currentAgent}`);
      } else {
        // Default sequential routing back to Supervisor for routing decisions
        nextState.currentAgent = "Supervisor";
      }

      return nextState;
    } catch (err: any) {
      logger.error("AGENT_GRAPH", `Execution failed in Node [${currentNode}]`, {
        error: err.message,
        stack: err.stack,
      });

      return {
        ...updatedState,
        status: "waiting_approval", // Safely hold on error for analyst intervention
        auditTrail: [
          ...updatedState.auditTrail,
          {
            timestamp: new Date().toISOString(),
            agent: currentNode,
            action: "STEP_FAILED",
            details: `Execution failed: ${err.message}`,
          },
        ],
      };
    }
  }
}

export const socGraph = new AgentGraph();
export type { IncidentState } from "./state";
