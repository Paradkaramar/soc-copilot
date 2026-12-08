"""
SOC Copilot - Agent Status Endpoint
Provides a simple workflow inventory view for the agent registry.
"""
from __future__ import annotations

from fastapi import APIRouter

from backend_python.agents.registry import AGENT_REGISTRY

router = APIRouter(prefix="/api", tags=["agents"])


@router.get("/agents")
async def list_agents():
    return {
        "agents": [
            {
                "name": descriptor.name,
                "responsibility": descriptor.responsibility,
                "approval_gate": descriptor.approval_gate,
            }
            for descriptor in AGENT_REGISTRY.values()
        ]
    }
