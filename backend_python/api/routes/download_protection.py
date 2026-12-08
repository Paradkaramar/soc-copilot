"""
SOC Copilot - Download Protection Routes
Exposes the pre-execution download interception pipeline to the SOC platform.

Endpoints:
    POST /api/download-protection/scan   - Scan an uploaded/downloaded file
    GET  /api/download-protection/decisions/:id - Retrieve a prior decision
    POST /api/download-protection/:id/approve   - Approve/reject a pending download

Security design:
    - Uploads are strictly size-limited (64 MB) to prevent resource exhaustion
    - Files are analyzed read-only; quarantined files are moved out of reach
    - Approval endpoints require Lead Security Analyst role
    - Decisions are auditable with evidence chain
"""
from __future__ import annotations

import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status

from backend_python.api.dependencies import require_roles
from backend_python.endpoint_agent.download_protection import (
    DownloadDecision,
    download_protection_pipeline,
)
from backend_python.logger import logger

router = APIRouter(prefix="/api/download-protection", tags=["download-protection"])

MAX_UPLOAD_SIZE_BYTES = 64 * 1024 * 1024  # 64 MB
QUARANTINE_DIR = os.path.join(os.getcwd(), "quarantine")

# In-memory decision store for retrieval and approval flows.
_decisions: Dict[str, DownloadDecision] = {}


async def _save_upload(upload: UploadFile) -> str:
    """Persist an uploaded file to a temp location, enforcing size limits."""
    if upload.size and upload.size > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum upload size of {MAX_UPLOAD_SIZE_BYTES} bytes",
        )

    suffix = Path(upload.filename or "upload.bin").suffix or ".bin"
    temp_path = Path(tempfile.gettempdir()) / f"soc_copilot_upload_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{os.urandom(4).hex()}{suffix}"
    try:
        total = 0
        with open(temp_path, "wb") as fh:
            while True:
                chunk = await upload.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_SIZE_BYTES:
                    fh.close()
                    temp_path.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"File exceeds maximum upload size of {MAX_UPLOAD_SIZE_BYTES} bytes",
                    )
                fh.write(chunk)
        logger.info("DOWNLOAD_PROTECTION_ROUTES", f"Upload persisted: {temp_path.name} ({total} bytes)")
        return str(temp_path)
    except HTTPException:
        raise
    except Exception as exc:
        temp_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Failed to persist upload: {exc}") from exc


@router.post("/scan")
async def scan_download(
    file: UploadFile = File(...),
    user: dict = Depends(require_roles("Lead Security Analyst", "SOC Analyst Tier 1")),
):
    """
    Analyze an uploaded/downloaded file through the full protection pipeline.
    Returns a DownloadDecision with verdict, risk score, evidence, and action.
    """
    temp_path = await _save_upload(file)
    try:
        decision = await download_protection_pipeline.protect_download(temp_path)
        _decisions[decision.decision_id] = decision
        return decision.to_dict()
    finally:
        # Remove the temp copy after analysis. Quarantined files have already been moved.
        if os.path.exists(temp_path):
            try:
                os.unlink(temp_path)
            except OSError:
                pass


@router.get("/decisions/{decision_id}")
async def get_decision(
    decision_id: str,
    user: dict = Depends(require_roles("Lead Security Analyst", "SOC Analyst Tier 1")),
):
    """Retrieve a prior download protection decision by ID."""
    decision = _decisions.get(decision_id)
    if not decision:
        raise HTTPException(status_code=404, detail="Decision not found")
    return decision.to_dict()


@router.post("/decisions/{decision_id}/approve")
async def approve_decision(
    decision_id: str,
    body: Dict[str, Any],
    user: dict = Depends(require_roles("Lead Security Analyst")),
):
    """
    Approve or reject a download that requires analyst approval.
    Body: {approved: bool, analyst: str, reasoning?: str}
    """
    decision = _decisions.get(decision_id)
    if not decision:
        raise HTTPException(status_code=404, detail="Decision not found")
    if not decision.approval_required:
        raise HTTPException(status_code=400, detail="This decision does not require approval")

    approved = bool(body.get("approved", False))
    analyst = str(body.get("analyst", "unknown"))
    reasoning = str(body.get("reasoning") or "")

    controller = download_protection_pipeline.approval_controller
    decision_record = (
        controller.approve_action(
            action=decision.approval_action or "allow_execution",
            analyst=analyst,
            reasoning=reasoning or "Analyst approved execution of the file.",
            confidence=decision.confidence_score,
            evidence=decision.evidence,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        if approved
        else controller.reject_action(
            action=decision.approval_action or "allow_execution",
            analyst=analyst,
            reasoning=reasoning or "Analyst rejected execution of the file.",
            timestamp=datetime.now(timezone.utc).isoformat(),
            evidence=decision.evidence,
        )
    )

    decision.verdict = "allow" if approved else "block"
    decision.recommended_action = "allow_execution" if approved else "quarantine_file"
    if not approved:
        quarantine_path = download_protection_pipeline._quarantine_file(decision.file_path, decision.decision_id)
        decision.quarantine_path = quarantine_path
    _decisions[decision_id] = decision

    logger.security(
        "DOWNLOAD_PROTECTION_ROUTES",
        f"Download {decision_id} {'APPROVED' if approved else 'REJECTED'} by {analyst}",
        audit_id=decision_id,
        context={"approved": approved, "analyst": analyst, "reasoning": reasoning},
    )
    return {"decision": decision.to_dict(), "approval": decision_record.to_dict()}

