"""
SOC Copilot - Agent Registry
Enumerates the enterprise workflow agents and pairs them with their
responsibility contract for the LangGraph orchestration layer.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class AgentDescriptor:
    name: str
    responsibility: str
    entrypoint: Optional[str] = None
    approval_gate: bool = False


AGENT_REGISTRY: dict[str, AgentDescriptor] = {
    "Supervisor": AgentDescriptor(
        name="Supervisor",
        responsibility="Route requests, maintain workflow state, and hold approvals.",
        entrypoint="supervisor",
        approval_gate=False,
    ),
    "Triage": AgentDescriptor(
        name="Triage",
        responsibility="Severity scoring, deduplication, and risk classification.",
        entrypoint="triage",
        approval_gate=False,
    ),
    "IOC_Enrichment": AgentDescriptor(
        name="IOC_Enrichment",
        responsibility="Threat-intel enrichment for IPs, domains, hashes, URLs, and emails.",
        entrypoint="ioc_enrichment",
        approval_gate=False,
    ),
    "MITRE_Mapper": AgentDescriptor(
        name="MITRE_Mapper",
        responsibility="Map indicators and behaviors to ATT&CK tactics and techniques.",
        entrypoint="mitre_mapper",
        approval_gate=False,
    ),
    "Investigation_Agent": AgentDescriptor(
        name="Investigation_Agent",
        responsibility="Reason, query context, and develop evidence-backed hypotheses.",
        entrypoint="investigation_agent",
        approval_gate=False,
    ),
    "Attack_Story_Generator": AgentDescriptor(
        name="Attack_Story_Generator",
        responsibility="Narrate the incident in ATT&CK lifecycle terms with evidence.",
        entrypoint="attack_story_generator",
        approval_gate=False,
    ),
    "Threat_Prediction": AgentDescriptor(
        name="Threat_Prediction",
        responsibility="Predict likely follow-on attacker behavior and persistence paths.",
        entrypoint="threat_prediction",
        approval_gate=False,
    ),
    "Reporting": AgentDescriptor(
        name="Reporting",
        responsibility="Compile executive summary, technical narrative, and evidence export.",
        entrypoint="reporting",
        approval_gate=False,
    ),
    "Human_Approval": AgentDescriptor(
        name="Human_Approval",
        responsibility="Gate dangerous actions behind analyst authorization and evidence.",
        entrypoint="human_approval",
        approval_gate=True,
    ),
}


def get_agent_descriptor(agent_name: str) -> AgentDescriptor:
    """Return the registered descriptor for a named agent node."""
    return AGENT_REGISTRY[agent_name]
