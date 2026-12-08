"""
SOC Copilot - LangGraph Agent Skeleton
This module provides the initial shared-state graph for the Supervisor,
Triage, IOC Enrichment, MITRE Mapping, Investigation, Attack Story,
Threat Prediction, and Reporting workflow.
"""
from __future__ import annotations

from typing import Callable, TypedDict, List, Literal

try:
    from langgraph.graph import StateGraph, START, END
except ImportError:  # pragma: no cover - dependency-safe import for skeleton-only phase
    class _FallbackCompiledGraph:
        def __init__(self, nodes: dict[str, Callable[[dict[str, object]], dict[str, object]]], edges: list[tuple[str, str]]) -> None:
            self._nodes = nodes
            self._edges = edges

        def _resolve_order(self) -> list[str]:
            start_nodes = [source for source, _ in self._edges if source == START]
            if not start_nodes:
                return list(self._nodes.keys())

            order: list[str] = []
            current = START
            seen: set[str] = set()
            while current != END:
                next_edges = [target for source, target in self._edges if source == current]
                if not next_edges:
                    break
                target = next_edges[0]
                if target in seen:
                    break
                seen.add(target)
                order.append(target)
                current = target
            return order

        def invoke(self, state: dict[str, object]) -> dict[str, object]:
            for node_name in self._resolve_order():
                if node_name in self._nodes:
                    state = self._nodes[node_name](state)
            return state

    class _FallbackStateGraph:
        def __init__(self, state_type: type[dict[str, object]]) -> None:
            self._state_type = state_type
            self._nodes: dict[str, Callable[[dict[str, object]], dict[str, object]]] = {}
            self._edges: list[tuple[str, str]] = []

        def add_node(self, name: str, fn: Callable[[dict[str, object]], dict[str, object]]) -> "_FallbackStateGraph":
            self._nodes[name] = fn
            return self

        def add_edge(self, source: str, target: str) -> "_FallbackStateGraph":
            self._edges.append((source, target))
            return self

        def compile(self) -> _FallbackCompiledGraph:
            return _FallbackCompiledGraph(self._nodes, self._edges)

    StateGraph = _FallbackStateGraph
    START = "__start__"
    END = "__end__"


class AgentState(TypedDict, total=False):
    incident_id: str
    status: Literal["new", "triaging", "enriching", "investigating", "generating_report", "completed"]
    current_agent: str
    risk_score: int
    confidence_score: int
    approvals_required: List[str]
    approvals_granted: dict[str, object]
    audit_trail: List[dict[str, str]]
    raw_logs: str


def _append_audit(state: AgentState, agent: str, action: str, details: str) -> None:
    state.setdefault("audit_trail", []).append({
        "timestamp": "",
        "agent": agent,
        "action": action,
        "details": details,
    })


def supervisor_node(state: AgentState) -> AgentState:
    """Route incoming investigation to the correct workflow branch."""
    state["current_agent"] = "Supervisor"
    state["status"] = "triaging"
    _append_audit(state, "Supervisor", "ROUTE", "Supervisor agent received investigation request.")
    return state


def triage_node(state: AgentState) -> AgentState:
    """Perform severity, deduplication, and business impact scoring."""
    state["current_agent"] = "Triage"
    state["status"] = "enriching"
    state["risk_score"] = max(30, min(100, int(state.get("risk_score", 0)) or 30))
    state["confidence_score"] = max(85, min(100, int(state.get("confidence_score", 85))))
    _append_audit(state, "Triage", "SEVERITY_SCORE", "Severity classification and business impact scoring completed.")
    return state


def ioc_enrichment_node(state: AgentState) -> AgentState:
    state["current_agent"] = "IOC_Enrichment"
    state["status"] = "enriching"
    state["confidence_score"] = max(state.get("confidence_score", 85), 90)
    _append_audit(state, "IOC_Enrichment", "ENRICH", "IOC enrichment and indicator normalization executed.")
    return state


def mitre_mapper_node(state: AgentState) -> AgentState:
    state["current_agent"] = "MITRE_Mapper"
    state["status"] = "investigating"
    state["confidence_score"] = max(state.get("confidence_score", 85), 92)
    _append_audit(state, "MITRE_Mapper", "ATTACK_MAP", "Mapped suspicious behavior to ATT&CK tactics and techniques.")
    return state


def investigation_node(state: AgentState) -> AgentState:
    state["current_agent"] = "Investigation_Agent"
    state["status"] = "investigating"
    state["risk_score"] = max(state.get("risk_score", 30), 80)
    state["confidence_score"] = max(state.get("confidence_score", 85), 94)
    _append_audit(state, "Investigation_Agent", "HYPOTHESIS", "Evidence-backed hypothesis generation completed.")
    return state


def attack_story_node(state: AgentState) -> AgentState:
    state["current_agent"] = "Attack_Story_Generator"
    state["status"] = "generating_report"
    state["confidence_score"] = max(state.get("confidence_score", 85), 88)
    _append_audit(state, "Attack_Story_Generator", "ATTACK_STORY", "Narrative attack story compiled from telemetry and IOC evidence.")
    return state


def threat_prediction_node(state: AgentState) -> AgentState:
    state["current_agent"] = "Threat_Prediction"
    state["status"] = "generating_report"
    state["risk_score"] = max(state.get("risk_score", 30), 90)
    _append_audit(state, "Threat_Prediction", "PREDICT", "Predicted persistence and follow-on adversary behavior.")
    return state


def reporting_node(state: AgentState) -> AgentState:
    state["current_agent"] = "Reporting"
    state["status"] = "completed"
    state["confidence_score"] = max(state.get("confidence_score", 85), 96)
    _append_audit(state, "Reporting", "REPORT_COMPLETE", "Executive and technical report export prepared.")
    return state


def build_agent_graph() -> "StateGraph":
    """Build a stateful graph compatible with LangGraph orchestration."""
    builder = StateGraph(AgentState)
    builder.add_node("supervisor", supervisor_node)
    builder.add_node("triage", triage_node)
    builder.add_node("ioc_enrichment", ioc_enrichment_node)
    builder.add_node("mitre_mapper", mitre_mapper_node)
    builder.add_node("investigation", investigation_node)
    builder.add_node("attack_story", attack_story_node)
    builder.add_node("threat_prediction", threat_prediction_node)
    builder.add_node("reporting", reporting_node)

    builder.add_edge(START, "supervisor")
    builder.add_edge("supervisor", "triage")
    builder.add_edge("triage", "ioc_enrichment")
    builder.add_edge("ioc_enrichment", "mitre_mapper")
    builder.add_edge("mitre_mapper", "investigation")
    builder.add_edge("investigation", "attack_story")
    builder.add_edge("attack_story", "threat_prediction")
    builder.add_edge("threat_prediction", "reporting")
    builder.add_edge("reporting", END)
    return builder.compile()
