"""
SOC Copilot - Agent Workflow Execution Layer
Implements a stateful LangGraph-style orchestration contract for the
enterprise incident workflow. The execution model is intentionally
human-in-the-loop, explainable, and auditable.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend_python.agents.langgraph import build_agent_graph, AgentState
from backend_python.endpoint_agent.monitor import collect_endpoint_evidence
from backend_python.logger import logger


def _infer_required_actions(raw_logs: str) -> List[str]:
    """Return the minimum set of human approval actions suggested by the evidence."""
    lowered = (raw_logs or "").lower()
    actions: List[str] = []

    if any(token in lowered for token in ("powershell", "download", "start-process", "payload")):
        actions.extend(["process_kill", "file_delete", "network_isolate"])
    if "service" in lowered:
        actions.append("service_disable")
    if "firewall" in lowered:
        actions.append("firewall_change")
    if "user" in lowered and "block" in lowered:
        actions.append("user_block")

    return list(dict.fromkeys(actions))


def _add_audit_entry(state: Dict[str, Any], agent: str, action: str, details: str) -> None:
    state.setdefault("auditTrail", []).append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": agent,
            "action": action,
            "details": details,
        }
    )


def execute_agent_workflow(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Run a lightweight stateful graph over the incident object.

    The workflow is intentionally deterministic and evidence-driven so that the
    platform can safely degrade to an auditable, explainable route when the LLM
    backend is unavailable.
    """
    graph = build_agent_graph()
    incident_actions = _infer_required_actions(incident.get("rawLogs", ""))
    endpoint_events = collect_endpoint_evidence(incident.get("rawLogs", ""))
    incident["endpointEvents"] = endpoint_events
    state: AgentState = {
        "incident_id": incident.get("id", ""),
        "status": incident.get("status", "new"),
        "current_agent": incident.get("currentAgent", "Supervisor"),
        "risk_score": int(incident.get("riskScore", 30)),
        "confidence_score": int(incident.get("confidenceScore", 85)),
        "approvals_required": incident.get("approvalsRequired", incident_actions),
        "approvals_granted": incident.get("approvalsGranted", {}),
        "audit_trail": incident.get("auditTrail", []),
        "raw_logs": incident.get("rawLogs", ""),
    }

    try:
        state = graph.invoke(state)
    except Exception as exc:
        logger.warn("WORKFLOW", f"Workflow execution degraded gracefully: {exc}", {"incident_id": state.get("incident_id")})
        _add_audit_entry(state, "Supervisor", "WORKFLOW_FALLBACK", "LangGraph execution fallback engaged.")

    incident["status"] = state.get("status", incident.get("status", "new"))
    incident["currentAgent"] = state.get("current_agent", incident.get("currentAgent", "Supervisor"))
    incident["riskScore"] = int(state.get("risk_score", incident.get("riskScore", 30)))
    incident["confidenceScore"] = int(state.get("confidence_score", incident.get("confidenceScore", 85)))
    incident["approvalsRequired"] = state.get("approvals_required", incident.get("approvalsRequired", incident_actions))
    incident["approvalsGranted"] = state.get("approvals_granted", incident.get("approvalsGranted", {}))
    incident["auditTrail"] = state.get("audit_trail", incident.get("auditTrail", []))
    incident["endpointEvents"] = endpoint_events

    if incident.get("riskScore", 0) >= 85:
        _add_audit_entry(
            incident,
            "Threat_Prediction",
            "RISK_ELEVATED",
            "Workflow elevated investigation risk due to high-confidence adversarial indicators.",
        )
        if not incident["approvalsRequired"]:
            incident["approvalsRequired"] = incident_actions
        _add_audit_entry(
            incident,
            "Human_Approval",
            "APPROVAL_REQUIRED",
            f"Human approval required for dangerous endpoint actions: {', '.join(incident['approvalsRequired'])}.",
        )

    logger.info("WORKFLOW", f"Workflow completed for incident {incident.get('id')}", {"status": incident.get("status")})
    return incident
