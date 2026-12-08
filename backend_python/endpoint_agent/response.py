"""
SOC Copilot - Human Approval Response Boundary
Defines the safety-gated response contract for critical endpoint actions.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class ApprovalDecision:
    action: str
    approved: bool
    analyst: str
    reasoning: str
    confidence: int
    timestamp: str
    evidence: list[str]
    agent: str = "Human_Approval"

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class EndpointResponseController:
    """Enforces human-in-the-loop approval for dangerous actions only."""

    def __init__(self) -> None:
        self._approved_actions: set[str] = set()

    def approve_action(
        self,
        action: str,
        analyst: str,
        reasoning: str,
        confidence: int,
        evidence: list[str],
        timestamp: str,
    ) -> ApprovalDecision:
        """Authorize a critical endpoint action after explicit analyst review."""
        approved = True
        self._approved_actions.add(action)
        return ApprovalDecision(
            action=action,
            approved=approved,
            analyst=analyst,
            reasoning=reasoning,
            confidence=max(0, min(100, confidence)),
            timestamp=timestamp,
            evidence=evidence,
        )

    def reject_action(
        self,
        action: str,
        analyst: str,
        reasoning: str,
        confidence: int = 0,
        timestamp: str = "",
        evidence: list[str] | None = None,
    ) -> ApprovalDecision:
        """Explicitly deny a dangerous endpoint action when the evidence is not sufficient."""
        return ApprovalDecision(
            action=action,
            approved=False,
            analyst=analyst,
            reasoning=reasoning,
            confidence=max(0, min(100, confidence)),
            timestamp=timestamp,
            evidence=list(evidence or []),
        )
