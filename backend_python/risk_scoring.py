"""
SOC Copilot - Risk Scoring Engine
Calculates dynamic risk scores based on severity, IOC maliciousness, and alert counts.
"""
from typing import List, Dict, Any
from backend_python.logger import logger


def calculate_risk_score(
    severity: str,
    iocs: List[Dict[str, Any]],
    detections_count: int
) -> int:
    """
    Calculate a risk score from 0-100.
    Factors: base severity, malicious IOC count, detection alerts.
    """
    score = 20  # baseline

    # Severity boost
    severity = severity.upper()
    if severity == "CRITICAL":
        score += 35
    elif severity == "HIGH":
        score += 25
    elif severity == "MEDIUM":
        score += 15

    # Malicious IOC boost (capped at 30)
    malicious_count = sum(
        1 for ioc in iocs if ioc.get("reputation") == "malicious"
    )
    score += min(malicious_count * 10, 30)

    # Detection alert boost (capped at 25)
    score += min(detections_count * 12, 25)

    final_score = max(5, min(score, 100))
    logger.info("RISK_SCORE", f"Calculated risk score: {final_score}/100", {
        "base_severity": severity,
        "malicious_iocs": malicious_count,
        "detections": detections_count,
    })
    return final_score


def get_severity_max(alerts: List[Dict[str, Any]]) -> str:
    """Get the maximum severity from a list of alerts."""
    severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    max_rank = 1
    max_sev = "LOW"
    for alert in alerts:
        sev = alert.get("severity", "LOW").upper()
        rank = severity_rank.get(sev, 1)
        if rank > max_rank:
            max_rank = rank
            max_sev = sev
    return max_sev
