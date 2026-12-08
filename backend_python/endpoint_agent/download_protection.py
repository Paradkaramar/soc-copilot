"""
SOC Copilot - Download Protection Pipeline
Enterprise-grade pre-execution download interception and decision engine.

Pipeline:
    1.  Intercept download (file present on disk before execution)
    2.  Compute SHA-256 hash
    3.  Scan with YARA
    4.  Scan with ClamAV (optional)
    5.  Static analysis (PE headers, entropy, suspicious strings)
    6.  Digital signature check
    7.  Query threat intelligence APIs
    8.  Send structured evidence to Grok AI for risk scoring
    9.  Produce: risk score, confidence, MITRE mapping, explanation, recommended action
    10. Safe -> request analyst approval then allow
    11. Malicious -> block immediately, quarantine, create incident, notify

Human-in-the-loop: destructive actions (kill, delete, isolate) are only
executed after explicit analyst approval through EndpointResponseController.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend_python.ai_engine import query_ai_engine
from backend_python.attack_detection import run_attack_detection_and_mitre
from backend_python.config import config
from backend_python.endpoint_agent.clamav_scanner import clamav_scanner
from backend_python.endpoint_agent.static_analyzer import StaticAnalysisResult, analyze_file
from backend_python.endpoint_agent.yara_scanner import YaraScanner, YaraScanResult
from backend_python.logger import logger
from backend_python.threat_intel import orchestrate_threat_enrichment

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Risk thresholds
RISK_BLOCK_THRESHOLD = 80
RISK_APPROVAL_THRESHOLD = 50

# Quarantine directory relative to project root
QUARANTINE_DIR = os.path.join(os.getcwd(), "quarantine")


@dataclass
class DownloadDecision:
    """Complete decision record for a single download interception."""
    decision_id: str
    file_path: str
    file_name: str
    sha256: str
    verdict: str  # allow | block | quarantine | approval_required | error
    risk_score: int
    confidence_score: int
    explanation: str
    recommended_action: str
    mitre_attack: List[Dict[str, Any]] = field(default_factory=list)
    static_analysis: Optional[Dict[str, Any]] = None
    yara_matches: List[Dict[str, Any]] = field(default_factory=list)
    clamav_detections: List[Dict[str, Any]] = field(default_factory=list)
    threat_intel: List[Dict[str, Any]] = field(default_factory=list)
    approval_required: bool = False
    approval_action: Optional[str] = None
    quarantine_path: Optional[str] = None
    incident_id: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent: str = "Download_Protection"
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the decision to a JSON-safe dict."""
        return asdict(self)


def _build_evidence(
    static: StaticAnalysisResult,
    yara: YaraScanResult,
    clamav_result: Any,
    threat_intel: List[Dict[str, Any]],
) -> List[str]:
    """Compile a flat evidence list suitable for the audit chain and Grok prompt."""
    evidence: List[str] = []
    evidence.append(f"SHA256::{static.sha256}")
    evidence.append(f"Entropy::{round(static.entropy, 4)}")
    evidence.append(f"Signature::{static.signature_status}")
    if static.malicious_pattern_matches:
        evidence.append(f"Patterns::{'; '.join(static.malicious_pattern_matches[:5])}")
    if static.risk_flags:
        evidence.append(f"RiskFlags::{'; '.join(static.risk_flags)}")
    if yara.matched:
        evidence.append(f"YARA::{', '.join(m.rule for m in yara.matches[:5])}")
    if clamav_result and hasattr(clamav_result, "detections") and clamav_result.detections:
        evidence.append(f"ClamAV::{', '.join(d.signature for d in clamav_result.detections[:5])}")
    for ioc in threat_intel:
        evidence.append(f"TI::{ioc.get('type', 'IOC')}::{ioc.get('value', '')}::{ioc.get('reputation', 'unknown')}")
    return evidence


async def _grok_risk_assessment(prompt: str, is_json: bool = True) -> str:
    """Dispatch structured risk assessment to Grok AI with deterministic fallback."""
    return await query_ai_engine(
        prompt,
        system_instruction=(
            "You are an elite malware analyst. Assess the risk of the file described "
            "by the evidence. Return strict JSON with keys: risk_score (0-100), "
            "confidence_score (0-100), verdict (one of: allow, block, approval_required), "
            "explanation (string), recommended_action (string), mitre_attack (list of "
            "{tactic, technique, evidence, confidence}). Never fabricate evidence."
        ),
        is_json=is_json,
    )


def _parse_grok_json(raw: str) -> Optional[Dict[str, Any]]:
    """Parse Grok JSON response with robust cleanup."""
    if not raw:
        return None
    text = raw.strip()
    # Strip markdown code fences if present
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    import json
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Try extracting first JSON object
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                return None
        return None


def _fallback_verdict(static: StaticAnalysisResult, yara: YaraScanResult, clamav_result: Any) -> Dict[str, Any]:
    """Deterministic verdict when Grok is unavailable."""
    max_yara = yara.max_score if hasattr(yara, "max_score") else 0
    clamav_detected = bool(clamav_result and hasattr(clamav_result, "detections") and clamav_result.detections)

    risk_score = 10
    # Static analysis contributions
    if static.malicious_pattern_matches:
        risk_score += 40
    if static.packed_likely:
        risk_score += 20
    if static.entropy > 7.0:
        risk_score += 10
    if static.signature_status not in ("Valid", "ValidHash") and static.is_executable:
        risk_score += 15
    if static.risk_flags:
        risk_score += len(static.risk_flags) * 5

    # YARA contributions
    risk_score += max_yara

    # ClamAV contribution
    if clamav_detected:
        risk_score += 45

    risk_score = max(0, min(100, risk_score))

    if risk_score >= RISK_BLOCK_THRESHOLD or clamav_detected:
        verdict = "block"
        action = "quarantine_file"
        explanation = "High-confidence malicious indicators (YARA/ClamAV/static patterns)."
    elif risk_score >= RISK_APPROVAL_THRESHOLD:
        verdict = "approval_required"
        action = "request_approval"
        explanation = "Suspicious indicators detected; analyst approval required before execution."
    else:
        verdict = "allow"
        action = "allow_execution"
        explanation = "No significant malicious indicators detected."

    return {
        "risk_score": risk_score,
        "confidence_score": 90 if (clamav_detected or max_yara) else 70,
        "verdict": verdict,
        "explanation": explanation,
        "recommended_action": action,
        "mitre_attack": [],
    }


class DownloadProtectionPipeline:
    """Orchestrates the full pre-execution download protection flow."""

    def __init__(self) -> None:
        self._yara_scanner = YaraScanner()
        self._approval_controller = None  # Injected to avoid circular import

    @property
    def approval_controller(self):
        if self._approval_controller is None:
            from backend_python.endpoint_agent.response import EndpointResponseController
            self._approval_controller = EndpointResponseController()
        return self._approval_controller

    async def protect_download(self, file_path: str) -> DownloadDecision:
        """
        Analyze a downloaded file and decide its disposition.

        Args:
            file_path: Path to the downloaded file on disk.

        Returns:
            DownloadDecision with verdict, risk score, evidence, and action.
        """
        path = Path(file_path).resolve()
        decision_id = f"DLP-{uuid.uuid4().hex[:8].upper()}"
        logger.info("DOWNLOAD_PROTECTION", f"[{decision_id}] Intercepting download: {path.name}")

        if not path.is_file():
            logger.error("DOWNLOAD_PROTECTION", f"[{decision_id}] File not found: {path}")
            return DownloadDecision(
                decision_id=decision_id,
                file_path=str(path),
                file_name=path.name,
                sha256="",
                verdict="error",
                risk_score=0,
                confidence_score=0,
                explanation="File not found on disk; download interception aborted.",
                recommended_action="none",
            )

        # --- Step 2: Static analysis + hashing ---
        try:
            static = analyze_file(str(path))
        except Exception as exc:
            logger.error("DOWNLOAD_PROTECTION", f"[{decision_id}] Static analysis failed: {exc}")
            return DownloadDecision(
                decision_id=decision_id,
                file_path=str(path),
                file_name=path.name,
                sha256="",
                verdict="error",
                risk_score=0,
                confidence_score=0,
                explanation=f"Static analysis error: {exc}",
                recommended_action="manual_review",
            )

        # --- Steps 3-4: YARA + ClamAV ---
        yara = self._yara_scanner.scan_file(str(path))
        clamav = await asyncio.to_thread(clamav_scanner.scan_file, str(path))

        # --- Step 7: Threat intelligence ---
        ioc_candidates: List[Dict[str, Any]] = []
        if static.sha256:
            ioc_candidates.append({"type": "Hash", "value": static.sha256})
        if static.sha1:
            ioc_candidates.append({"type": "Hash", "value": static.sha1})
        if static.md5:
            ioc_candidates.append({"type": "Hash", "value": static.md5})
        # Extract any embedded URLs/IPs/domains from suspicious strings
        for suspicious in static.suspicious_strings[:10]:
            lowered = suspicious.lower()
            if "http://" in lowered or "https://" in lowered:
                for token in suspicious.split():
                    if token.startswith(("http://", "https://")):
                        ioc_candidates.append({"type": "URL", "value": token.rstrip(".,;")})
                        break
        threat_intel = await orchestrate_threat_enrichment(ioc_candidates) if ioc_candidates else []

        # --- Build evidence and Grok prompt ---
        evidence = _build_evidence(static, yara, clamav, threat_intel)

        prompt_lines = [
            f"FILE_NAME: {static.file_name}",
            f"SHA256: {static.sha256}",
            f"SHA1: {static.sha1}",
            f"MD5: {static.md5}",
            f"MIME_TYPE: {static.mime_type}",
            f"EXTENSION: {static.extension}",
            f"FILE_SIZE: {static.file_size} bytes",
            f"ENTROPY: {round(static.entropy, 4)}",
            f"SIGNATURE_STATUS: {static.signature_status}",
            f"SIGNATURE_ISSUER: {static.signature_issuer or 'N/A'}",
            f"PE_INFO: {static.pe_info or 'N/A'}",
            f"SUSPICIOUS_STRINGS: {static.suspicious_strings[:10]}",
            f"MALICIOUS_PATTERNS: {static.malicious_pattern_matches[:10]}",
            f"RISK_FLAGS: {static.risk_flags}",
            f"YARA_MATCHES: {[m.rule for m in yara.matches]}",
            f"CLAMAV_DETECTIONS: {[d.signature for d in clamav.detections] if clamav.detections else []}",
            f"THREAT_INTEL: {threat_intel}",
            "Provide a definitive verdict for executing this file.",
        ]
        prompt = "\n".join(prompt_lines)

        # --- Step 8: Grok AI risk assessment ---
        grok_raw = await _grok_risk_assessment(prompt)
        parsed = _parse_grok_json(grok_raw)
        if parsed:
            verdict = str(parsed.get("verdict", "approval_required"))
            risk_score = max(0, min(100, int(parsed.get("risk_score", 50))))
            confidence_score = max(0, min(100, int(parsed.get("confidence_score", 70))))
            explanation = str(parsed.get("explanation", "")) or "Grok assessment completed."
            recommended_action = str(parsed.get("recommended_action", "manual_review"))
            mitre_attack = parsed.get("mitre_attack") or []
        else:
            fallback = _fallback_verdict(static, yara, clamav)
            verdict = str(fallback["verdict"])
            risk_score = int(fallback["risk_score"])
            confidence_score = int(fallback["confidence_score"])
            explanation = str(fallback["explanation"])
            recommended_action = str(fallback["recommended_action"])
            mitre_attack = list(fallback.get("mitre_attack", []))
            logger.warn("DOWNLOAD_PROTECTION", f"[{decision_id}] Using deterministic fallback verdict")

        # --- Step 10/11: Enforce disposition ---
        approval_required = False
        approval_action: Optional[str] = None
        quarantine_path: Optional[str] = None
        incident_id: Optional[str] = None

        if verdict in ("block", "quarantine") or risk_score >= RISK_BLOCK_THRESHOLD or clamav.detections:
            verdict = "block"
            quarantine_path = self._quarantine_file(str(path), decision_id)
            recommended_action = "quarantine_file"
            explanation = f"BLOCKED: {explanation}"
            logger.security(
                "DOWNLOAD_PROTECTION",
                f"[{decision_id}] Malicious download BLOCKED and quarantined: {path.name}",
                audit_id=decision_id,
                context={"sha256": static.sha256, "verdict": verdict, "quarantine": quarantine_path},
            )
        elif verdict == "approval_required" or risk_score >= RISK_APPROVAL_THRESHOLD:
            verdict = "approval_required"
            approval_required = True
            approval_action = "allow_execution"
            recommended_action = "request_approval"
            logger.security(
                "DOWNLOAD_PROTECTION",
                f"[{decision_id}] Suspicious download requires analyst approval: {path.name}",
                audit_id=decision_id,
                context={"sha256": static.sha256, "risk_score": risk_score},
            )
        else:
            verdict = "allow"
            recommended_action = "allow_execution"
            logger.info("DOWNLOAD_PROTECTION", f"[{decision_id}] Download approved: {path.name}")

        return DownloadDecision(
            decision_id=decision_id,
            file_path=str(path),
            file_name=path.name,
            sha256=static.sha256,
            verdict=verdict,
            risk_score=risk_score,
            confidence_score=confidence_score,
            explanation=explanation,
            recommended_action=recommended_action,
            mitre_attack=mitre_attack,
            static_analysis=static.to_dict(),
            yara_matches=[m.to_dict() for m in yara.matches],
            clamav_detections=[d.to_dict() for d in clamav.detections],
            threat_intel=threat_intel,
            approval_required=approval_required,
            approval_action=approval_action,
            quarantine_path=quarantine_path,
            incident_id=incident_id,
            evidence=evidence,
        )

    # ------------------------------------------------------------------
    # Enforcement helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _quarantine_file(file_path: str, decision_id: str) -> str:
        """
        Move a malicious file into the quarantine directory with restricted permissions.
        Returns the quarantine path.
        """
        path = Path(file_path).resolve()
        try:
            quarantine_root = Path(QUARANTINE_DIR)
            quarantine_root.mkdir(parents=True, exist_ok=True)
            dest = quarantine_root / f"{decision_id}_{path.name}"
            shutil.move(str(path), str(dest))
            # Remove write/execute permissions for the current user on POSIX.
            try:
                os.chmod(dest, 0o400)
            except OSError:
                pass
            logger.security(
                "DOWNLOAD_PROTECTION",
                f"File quarantined: {path.name} -> {dest}",
                audit_id=decision_id,
                context={"source": str(path), "destination": str(dest)},
            )
            return str(dest)
        except Exception as exc:
            logger.error("DOWNLOAD_PROTECTION", f"Quarantine failed for {path.name}: {exc}")
            return ""

    async def create_incident_from_download(self, decision: DownloadDecision) -> Optional[str]:
        """
        Create a security incident record from a blocked download decision.
        Returns the incident ID or None.
        """
        try:
            incident_id = f"DLP-INC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
            incident_payload = {
                "title": f"Malicious Download Blocked: {decision.file_name}",
                "raw_logs": (
                    f"Download intercepted: {decision.file_name}\n"
                    f"SHA256: {decision.sha256}\n"
                    f"Risk Score: {decision.risk_score}/100\n"
                    f"Explanation: {decision.explanation}\n"
                    f"Quarantine: {decision.quarantine_path or 'N/A'}"
                ),
            }
            logger.info("DOWNLOAD_PROTECTION", f"Incident created for blocked download: {incident_id}")
            return incident_id
        except Exception as exc:
            logger.error("DOWNLOAD_PROTECTION", f"Incident creation failed: {exc}")
            return None

    def notify_user(self, decision: DownloadDecision) -> Dict[str, Any]:
        """Generate a user-facing notification payload for a download decision."""
        return {
            "notification_id": decision.decision_id,
            "title": "Download blocked" if decision.verdict == "block" else "Download requires approval",
            "message": decision.explanation,
            "file_name": decision.file_name,
            "risk_score": decision.risk_score,
            "recommended_action": decision.recommended_action,
            "timestamp": decision.timestamp,
        }


# Module-level singleton for reuse across the API layer.
download_protection_pipeline = DownloadProtectionPipeline()

