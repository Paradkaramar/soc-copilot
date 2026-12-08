"""
SOC Copilot - Endpoint Monitoring Routes
Exposes live Windows endpoint telemetry and agent status to the SOC platform.

Security design:
    - All endpoints require analyst authentication (RBAC)
    - Telemetry responses are PII-masked at the collector boundary
    - Collection-only; no destructive actions are available here
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend_python.api.dependencies import rate_limit, require_roles
from backend_python.endpoint_agent.monitor import EndpointMonitor, endpoint_monitor
from backend_python.logger import logger

router = APIRouter(prefix="/api/endpoints", tags=["endpoints"])

# A registry of active endpoint monitors keyed by agent_id.
_active_monitors: Dict[str, EndpointMonitor] = {}


def _get_monitor(agent_id: str) -> EndpointMonitor:
    """Return the monitor for an agent, creating a dedicated instance on first use."""
    if agent_id not in _active_monitors:
        _active_monitors[agent_id] = EndpointMonitor()
        logger.info("ENDPOINT_ROUTES", f"Registered endpoint agent: {agent_id}")
    return _active_monitors[agent_id]


@router.get("/agents")
async def list_endpoint_agents(
    user: dict = Depends(require_roles("Lead Security Analyst", "SOC Analyst Tier 1")),
):
    """Return the registry of active endpoint agents and their buffer sizes."""
    return {
        "agents": [
            {
                "agent_id": agent_id,
                "buffered_events": len(monitor.snapshot()),
                "hostname": monitor.snapshot()[0].hostname if monitor.snapshot() else None,
            }
            for agent_id, monitor in _active_monitors.items()
        ]
    }


@router.get("/{agent_id}/status")
async def endpoint_agent_status(
    agent_id: str,
    user: dict = Depends(require_roles("Lead Security Analyst", "SOC Analyst Tier 1")),
):
    """Return the live health and buffered telemetry snapshot for an endpoint agent."""
    monitor = _get_monitor(agent_id)
    snapshot = monitor.snapshot_dicts()
    return {
        "agent_id": agent_id,
        "status": "healthy",
        "buffered_events": len(snapshot),
        "events": snapshot[-200:],  # bounded response
        "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    }


@router.get("/{agent_id}/telemetry")
async def endpoint_telemetry(
    agent_id: str,
    user: dict = Depends(require_roles("Lead Security Analyst", "SOC Analyst Tier 1")),
):
    """Return the full on-demand telemetry snapshot (processes, network, registry, USB, logons)."""
    monitor = _get_monitor(agent_id)
    return monitor.full_snapshot()


@router.post("/{agent_id}/monitor")
async def start_endpoint_monitoring(
    agent_id: str,
    body: Optional[Dict[str, Any]] = None,
    user: dict = Depends(require_roles("Lead Security Analyst")),
):
    """Start (or reconfigure) live endpoint monitoring with optional watch directories."""
    watch_dirs = (body or {}).get("watch_directories") or []
    existing = _active_monitors.get(agent_id)
    if existing:
        existing.shutdown()
    monitor = EndpointMonitor(watch_directories=watch_dirs)
    _active_monitors[agent_id] = monitor
    logger.info("ENDPOINT_ROUTES", f"Started endpoint monitoring for {agent_id}")
    return {"agent_id": agent_id, "status": "monitoring", "watch_directories": watch_dirs}


@router.post("/{agent_id}/stop")
async def stop_endpoint_monitoring(
    agent_id: str,
    user: dict = Depends(require_roles("Lead Security Analyst")),
):
    """Gracefully stop live monitoring for an endpoint agent."""
    monitor = _active_monitors.pop(agent_id, None)
    if not monitor:
        raise HTTPException(status_code=404, detail="Endpoint agent not found")
    monitor.shutdown()
    return {"agent_id": agent_id, "status": "stopped"}


@router.post("/{agent_id}/evidence")
async def ingest_endpoint_evidence(
    agent_id: str,
    body: Dict[str, Any],
    user: dict = Depends(require_roles("Lead Security Analyst", "SOC Analyst Tier 1")),
):
    """Ingest raw log text from an endpoint agent and harvest telemetry evidence."""
    raw_logs = str(body.get("raw_logs") or "")
    if not raw_logs:
        raise HTTPException(status_code=400, detail="raw_logs is required")
    monitor = _get_monitor(agent_id)
    monitor.capture_from_raw_logs(raw_logs)
    return {"agent_id": agent_id, "harvested": len(monitor.snapshot_dicts())}

