"""
SOC Copilot - Attack Detection Engine
Detects brute force, SQL injection, XSS, path traversal, privilege escalation, malware payloads.
Maps to MITRE ATT&CK techniques.
"""
import re
from typing import List, Dict, Any, Tuple, Set
from backend_python.logger import logger


def run_attack_detection_and_mitre(
    parsed_logs: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Analyze parsed logs for attack patterns and MITRE ATT&CK mappings.
    Returns (alerts, mitre_mappings).
    """
    alerts: List[Dict[str, Any]] = []
    mappings: List[Dict[str, Any]] = []
    seen_mappings: Set[str] = set()

    sql_injection = re.compile(r'UNION\s+SELECT|SELECT.*FROM|INSERT\s+INTO|OR\s+1\s*=\s*1|--', re.IGNORECASE)
    xss_pattern = re.compile(r'<script>|alert\(|javascript:|onerror=', re.IGNORECASE)
    path_traversal = re.compile(r'\.\./\.\./|etc/passwd|boot\.ini', re.IGNORECASE)
    powershell_pattern = re.compile(r'powershell(?:\.exe)?|DownloadFile|Invoke-WebRequest|curl|wget|IEX\s*\(|Start-Process', re.IGNORECASE)

    failed_logons_count = 0
    failed_logon_ips: Set[str] = set()

    for log in parsed_logs:
        raw = log.get("raw", "")

        # 1. SQL Injection Detection
        if sql_injection.search(raw):
            alerts.append({
                "type": "SQL Injection Payload Detected",
                "severity": "CRITICAL",
                "description": "Potential SQL injection attempt targeting database endpoints.",
                "evidence": raw,
            })
            _add_mapping(mappings, seen_mappings, {
                "tactic": "Initial Access",
                "technique": "T1190 - Exploit Public-Facing Application",
                "evidence": f"SQL Injection payload found: {raw}",
                "confidence": 95,
            })

        # 2. XSS Detection
        if xss_pattern.search(raw):
            alerts.append({
                "type": "Cross Site Scripting Attempt",
                "severity": "HIGH",
                "description": "Script injection pattern identified in request.",
                "evidence": raw,
            })
            _add_mapping(mappings, seen_mappings, {
                "tactic": "Execution",
                "technique": "T1203 - Exploitation for Client Execution",
                "evidence": f"XSS scripting tags found: {raw}",
                "confidence": 90,
            })

        # 3. Path Traversal
        if path_traversal.search(raw):
            alerts.append({
                "type": "Directory Path Traversal Attempt",
                "severity": "HIGH",
                "description": "Relative file paths referencing system files.",
                "evidence": raw,
            })

        # 4. Failed Logon Count
        if "Failed User Logon" in log.get("eventType", "") or "Failed password" in raw:
            failed_logons_count += 1
            if log.get("sourceIp"):
                failed_logon_ips.add(log["sourceIp"])

        # 5. Privilege Escalation
        if "sudo:" in raw and ("root" in raw or "administrator" in raw.lower()):
            alerts.append({
                "type": "Suspicious Privilege Escalation",
                "severity": "HIGH",
                "description": "Execution of elevated command line binaries.",
                "evidence": raw,
            })
            _add_mapping(mappings, seen_mappings, {
                "tactic": "Privilege Escalation",
                "technique": "T1078 - Valid Accounts",
                "evidence": f"Elevated sudo: {raw}",
                "confidence": 85,
            })

        # 6. Malware Executables / PowerShell payload staging
        process = log.get("processName", "")
        if process and (process.endswith(".exe") or "powershell" in process.lower()) or powershell_pattern.search(raw):
            if ("DownloadFile" in raw or "curl" in raw.lower() or "wget" in raw.lower() or "Invoke-WebRequest" in raw or "Start-Process" in raw):
                alerts.append({
                    "type": "Malicious File Download Trigger",
                    "severity": "CRITICAL",
                    "description": "System utilities executing outbound web transfers.",
                    "evidence": raw,
                })
                _add_mapping(mappings, seen_mappings, {
                    "tactic": "Execution",
                    "technique": "T1059.001 - PowerShell",
                    "evidence": f"PowerShell execution chain downloaded and launched a payload: {raw}",
                    "confidence": 96,
                })
                _add_mapping(mappings, seen_mappings, {
                    "tactic": "Command and Control",
                    "technique": "T1105 - Ingress Tool Transfer",
                    "evidence": f"Download and execute: {raw}",
                    "confidence": 95,
                })

    # Brute Force Heuristics
    if failed_logons_count >= 3 or (failed_logons_count >= 1 and failed_logon_ips and any('administrator' in str(log.get('raw', '')).lower() or 'root' in str(log.get('raw', '')).lower() for log in parsed_logs)):
        alerts.append({
            "type": "Credential Brute Force",
            "severity": "CRITICAL",
            "description": f"Detected {failed_logons_count} failed authentication attempts from {len(failed_logon_ips)} hosts.",
            "evidence": f"Failed logons: {failed_logons_count}",
        })
        _add_mapping(mappings, seen_mappings, {
            "tactic": "Credential Access",
            "technique": "T1110 - Brute Force",
            "evidence": "Identified brute force login patterns.",
            "confidence": 90,
        })

    logger.info("ATTACK_DETECTION", f"Generated {len(alerts)} alerts and {len(mappings)} MITRE mappings")
    return alerts, mappings


def _add_mapping(mappings: List[Dict[str, Any]], seen: Set[str], mapping: Dict[str, Any]):
    """Add MITRE mapping if not already seen (dedup)."""
    key = f"{mapping['tactic']}:{mapping['technique']}"
    if key not in seen:
        seen.add(key)
        mappings.append(mapping)

