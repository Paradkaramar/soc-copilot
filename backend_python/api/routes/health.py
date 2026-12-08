"""
Health and readiness routes for the SOC Copilot API surface.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter

from backend_python.config import config
from backend_python.logger import logger

router = APIRouter(tags=["system"])


@router.get("/health")
async def health() -> dict[str, object]:
    """Readiness endpoint used by Docker, orchestrators, and operators."""
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": config.NODE_ENV,
        "api_version": "1.0.0",
        "gemini_connected": bool(config.GEMINI_API_KEY),
        "grok_connected": bool(config.GROK_API_KEY),
        "database_configured": bool(config.DATABASE_URL),
    }


@router.get("/health/ready")
async def readiness() -> dict[str, object]:
    """Deployment readiness endpoint that is safe to probe in production."""
    logger.info("HEALTH", "Readiness probe invoked")
    return {"status": "ready", "checks": {"config": "ok"}}
