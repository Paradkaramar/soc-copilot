"""
SOC Copilot - Incident Router
Provides the investigation lifecycle endpoints across the SOC Copilot
agent graph, including triage, approval, and workflow transitions.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend_python.agents.registry import get_agent_descriptor
from backend_python.agents.workflow import execute_agent_workflow
from backend_python.api.dependencies import rate_limit, require_roles
from backend_python.attack_detection import run_attack_detection_and_mitre
from backend_python.auth import get_current_user
from backend_python.endpoint_agent.response import EndpointResponseController
from backend_python.graph_generator import generate_relationship_graph
from backend_python.ioc_extractor import extract_iocs
from backend_python.log_parser import parse_and_normalize_logs
from backend_python.logger import logger
from backend_python.risk_scoring import calculate_risk_score, get_severity_max
from backend_python.services.incident_service import incident_service

router = APIRouter(prefix="/api", tags=["incidents"])


class LogPayload(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    raw_logs: str = Field(..., min_length=1)


class StepPayload(BaseModel):
    nextNode: Optional[str] = None


class ApprovalPayload(BaseModel):
    action: str = Field(..., min_length=1)
    approved: bool
    analyst: str = Field(..., min_length=1)
    reasoning: Optional[str] = None
    confidence: Optional[int] = Field(default=None, ge=0, le=100)
    evidence: Optional[List[str]] = None


class ChatPayload(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)


@router.get("/incidents")
async def list_incidents(user: dict = Depends(require_roles("Lead Security Analyst", "SOC Analyst Tier 1"))):
    return incident_service.list_incidents()


@router.get("/incidents/{inc_id}")
async def get_incident(inc_id: str):
    incident = incident_service.get_incident(inc_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get("/incidents/{inc_id}/logs")
async def get_incident_logs(inc_id: str):
    incident = incident_service.get_incident(inc_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_service.get_logs(inc_id)


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
async def create_incident(payload: LogPayload):
    inc_id = f"INC-{datetime.now(timezone.utc).year}-{datetime.now(timezone.utc).strftime('%m%d%H%M%S')}"
    incident = incident_service.create_empty_incident(inc_id, payload.title, payload.raw_logs)

    parsed_logs = parse_and_normalize_logs(payload.raw_logs)
    incident_service.set_logs(inc_id, parsed_logs)
    incident["logsAnalyzed"] = len(parsed_logs)

    extracted_iocs = extract_iocs(payload.raw_logs)
    incident["iocs"] = extracted_iocs

    alerts, mappings = run_attack_detection_and_mitre(parsed_logs)
    incident["mitreMappings"] = mappings

    max_severity = get_severity_max(alerts)
    incident["riskScore"] = calculate_risk_score(max_severity, extracted_iocs, len(alerts))
    incident["triageDetails"] = {
        "severity": max_severity,
        "deduplicated": True,
        "isFalsePositive": False,
        "businessImpact": f"Analysis identified {len(alerts)} attack indicators.",
        "assetCriticality": "Medium",
        "reasoning": f"Extracted {len(extracted_iocs)} IOCs and {len(mappings)} ATT&CK mappings.",
    }
    incident["timeline"] = [
        {
            "timestamp": entry["timestamp"],
            "event": entry["eventType"],
            "severity": entry["severity"],
            "source": entry.get("processName") or "Log Engine",
            "details": entry.get("raw", "")[:120],
        }
        for entry in parsed_logs
        if entry.get("severity") in {"HIGH", "CRITICAL", "MEDIUM"}
    ][:10]

    incident["evidenceSummary"] = {
        "iocCount": len(extracted_iocs),
        "mitreCount": len(mappings),
        "timelineCount": len(incident.get("timeline", [])),
        "endpointEventCount": len(incident.get("endpointEvents", [])),
        "riskScore": incident.get("riskScore", 30),
        "status": incident.get("status", "new"),
    }

    incident_service.set_chat_history(
        inc_id,
        [{"role": "assistant", "content": f"Parsed logs for {inc_id}. Identified {len(alerts)} alerts with risk score {incident['riskScore']}/100."}],
    )
    incident_service.store_incident(incident)
    logger.info("INCIDENT_ROUTER", f"Created incident {inc_id}")
    return incident


@router.post("/incidents/{inc_id}/step")
async def execute_step(inc_id: str, payload: StepPayload):
    incident = incident_service.get_incident(inc_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    next_node = payload.nextNode or incident.get("currentAgent", "Supervisor")
    descriptor = get_agent_descriptor(next_node)
    incident["currentAgent"] = descriptor.name
    incident["status"] = "investigating"
    incident["auditTrail"].append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": descriptor.name,
            "action": "STEP_COMPLETED",
            "details": f"Executed step for agent {descriptor.name}.",
        }
    )
    incident = execute_agent_workflow(incident)
    incident_service.store_incident(incident)
    return incident


@router.post("/incidents/{inc_id}/approve")
async def approve_action(inc_id: str, payload: ApprovalPayload):
    incident = incident_service.get_incident(inc_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    controller = EndpointResponseController()
    timestamp = datetime.now(timezone.utc).isoformat()

    ioc_evidence = [f"IOC::{item.get('type', 'Unknown')}::{item.get('value', '')}" for item in incident.get("iocs", [])]
    timeline_summary = [
        f"{entry.get('event', 'TimelineEvent')}::{entry.get('severity', 'UNKNOWN')}::{entry.get('details', entry.get('source', ''))}"
        for entry in incident.get("timeline", [])[:5]
    ]
    triage_reasoning = incident.get("triageDetails", {}).get("reasoning", "")
    endpoint_evidence = [
        f"{event.get('event_type', 'EndpointEvent')}::{event.get('source', 'UnknownSource')}::{event.get('details', {})}"
        for event in incident.get("endpointEvents", [])
    ]
    evidence = list(dict.fromkeys(ioc_evidence + timeline_summary + endpoint_evidence + ([triage_reasoning] if triage_reasoning else [])))
    if payload.evidence:
        evidence = list(dict.fromkeys(evidence + [str(item) for item in payload.evidence]))

    reasoning = payload.reasoning or (
        f"Analyst {payload.analyst} reviewed the endpoint evidence for {payload.action} "
        f"against the incident evidence set with risk score {incident.get('riskScore', 0)}/100, "
        f"severity {incident.get('triageDetails', {}).get('severity', 'UNKNOWN')}, "
        f"and {len(incident.get('iocs', []))} IOC candidates."
    )

    confidence = max(0, min(100, int(payload.confidence if payload.confidence is not None else incident.get("confidenceScore", 85))))
    if payload.approved:
        decision = controller.approve_action(
            action=payload.action,
            analyst=payload.analyst,
            reasoning=reasoning,
            confidence=confidence,
            evidence=evidence,
            timestamp=timestamp,
        )
    else:
        decision = controller.reject_action(
            action=payload.action,
            analyst=payload.analyst,
            reasoning=reasoning,
            confidence=0,
            timestamp=timestamp,
            evidence=evidence,
        )

    incident["status"] = "waiting_approval"
    incident["confidenceScore"] = confidence
    incident.setdefault("approvalsGranted", {})[payload.action] = {
        "approved": payload.approved,
        "analyst": payload.analyst,
        "timestamp": timestamp,
        "reasoning": reasoning,
        "confidence": confidence,
        "evidence": evidence,
        "decision": decision.to_dict(),
    }
    incident.setdefault("approvalDecisions", []).append(decision.to_dict())
    incident["decisionSummary"] = {
        "lastAction": payload.action,
        "lastApproved": payload.approved,
        "analyst": payload.analyst,
        "confidence": confidence,
        "reasoning": reasoning,
        "evidenceCount": len(evidence),
        "timestamp": timestamp,
    }
    incident["evidenceSummary"] = {
        "iocCount": len(incident.get("iocs", [])),
        "mitreCount": len(incident.get("mitreMappings", [])),
        "timelineCount": len(incident.get("timeline", [])),
        "endpointEventCount": len(incident.get("endpointEvents", [])),
        "riskScore": incident.get("riskScore", 30),
        "status": incident.get("status", "new"),
    }
    incident["auditTrail"].append(
        {
            "timestamp": timestamp,
            "agent": "Human_Approval",
            "action": "APPROVE" if payload.approved else "REJECT",
            "details": f"Analyst {payload.analyst} handled {payload.action}. Evidence count: {len(evidence)}.",
        }
    )
    incident_service.store_incident(incident)
    return incident


@router.post("/incidents/{inc_id}/chat")
async def post_chat_message(inc_id: str, payload: ChatPayload):
    incident = incident_service.get_incident(inc_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    history = incident_service.get_chat_history(inc_id)
    history.append({"role": "user", "content": payload.message})

    context = (
        f"Incident: {incident['title']}\n"
        f"Risk: {incident['riskScore']}/100\n"
        f"IOCs: {incident['iocs']}\n"
        f"Timeline: {incident['timeline']}"
    )
    reply = (
        f"Analysis complete for {incident['id']}. Current workflow state is {incident['status']} "
        f"and the next evidence-backed action is to review the live endpoints for "
        f"{', '.join(incident.get('approvalsRequired', [])) or 'the existing incident timeline'}."
    )
    history.append({"role": "assistant", "content": reply})
    incident_service.set_chat_history(inc_id, history)
    return {"history": history}


@router.get("/incidents/{inc_id}/chat")
async def get_chat_history(inc_id: str):
    return incident_service.get_chat_history(inc_id)


@router.get("/incidents/{inc_id}/summary")
async def incident_summary(inc_id: str):
    incident = incident_service.get_incident(inc_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    decision = incident.get("decisionSummary", {})
    summary_text = (
        f"Case {incident.get('id')} is in {incident.get('status')} state with risk "
        f"score {incident.get('riskScore', 0)}/100. It contains {len(incident.get('iocs', []))} IOC(s), "
        f"{len(incident.get('mitreMappings', []))} ATT&CK mapping(s), and "
        f"{len(incident.get('timeline', []))} timeline event(s)."
    )
    if decision.get("lastAction"):
        summary_text += (
            f" The most recent analyst decision was {decision.get('lastAction')} "
            f"and it was {'approved' if decision.get('lastApproved') else 'rejected'} "
            f"with confidence {decision.get('confidence', 0)}/100."
        )

    return {
        "id": incident.get("id"),
        "title": incident.get("title"),
        "status": incident.get("status"),
        "riskScore": incident.get("riskScore"),
        "confidenceScore": incident.get("confidenceScore"),
        "evidenceSummary": incident.get("evidenceSummary", {}),
        "decisionSummary": decision,
        "summary": summary_text,
    }


@router.get("/incidents/{inc_id}/relationship-graph")
async def relationship_graph(inc_id: str):
    incident = incident_service.get_incident(inc_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    logs = incident_service.get_logs(inc_id)
    graph = generate_relationship_graph(
        inc_id,
        incident.get("title", ""),
        incident.get("iocs", []),
        logs,
    )
    return graph
