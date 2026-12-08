"""Typed state definitions for SOC Copilot agent orchestration."""
from __future__ import annotations

from typing import TypedDict, List, Literal, Optional


class AgentContextState(TypedDict, total=False):
    incident_id: str
    title: str
    description: str
    raw_logs: str
    status: Literal["new", "triaging", "enriching", "investigating", "generating_report", "completed"]
    current_agent: str
    risk_score: int
    confidence_score: int
    approvals_required: List[str]
    approvals_granted: dict[str, dict[str, object]]
    audit_trail: List[dict[str, str]]


class GraphNodeState(TypedDict, total=False):
    supervisor: Optional[str]
    triage: Optional[str]
    ioc_enrichment: Optional[str]
    mitre_mapper: Optional[str]
    investigation: Optional[str]
    reporting: Optional[str]
