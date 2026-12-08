"""
SOC Copilot - Log Parsing Engine
Parses and normalizes Windows Event Logs, Linux Syslogs, Apache/Nginx, and Firewall logs.
"""
import re
from datetime import datetime
from typing import List, Dict, Any, Optional
from backend_python.logger import logger


def parse_and_normalize_logs(raw_text: str) -> List[Dict[str, Any]]:
    """
    Parse raw log text into a normalized schema.
    Supports: Windows Event Logs (Sysmon EventID), Linux Syslog (sshd, sudo),
              Apache/Nginx HTTP logs, and generic firewall logs.
    """
    lines = [l.strip() for l in raw_text.split("\n") if l.strip()]
    parsed_logs: List[Dict[str, Any]] = []

    for line in lines:
        log_entry = _parse_single_line(line)
        if log_entry:
            parsed_logs.append(log_entry)

    logger.info("LOG_PARSER", f"Parsed {len(parsed_logs)} log lines from raw input")
    return parsed_logs


def _parse_single_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a single log line and return normalized entry or None."""
    entry: Dict[str, Any] = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "sourceIp": "",
        "destIp": "",
        "username": "system",
        "eventType": "General Log Event",
        "severity": "LOW",
        "processName": "",
        "url": "",
        "domain": "",
        "raw": line,
    }

    # Extract IPs
    ip_matches = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', line)
    if ip_matches:
        entry["sourceIp"] = ip_matches[0]
    if len(ip_matches) > 1:
        entry["destIp"] = ip_matches[1]

    # Extract URLs
    url_match = re.search(
        r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&//=]*)',
        line, re.IGNORECASE
    )
    if url_match:
        entry["url"] = url_match.group(0)
        try:
            from urllib.parse import urlparse
            parsed = urlparse(entry["url"])
            entry["domain"] = parsed.hostname or ""
        except Exception:
            parts = entry["url"].split("/")
            entry["domain"] = parts[2] if len(parts) > 2 else ""

    # Windows Event Logs (Sysmon EventID)
    if "EventID=" in line:
        event_id_match = re.search(r'EventID=(\d+)', line)
        event_id = event_id_match.group(1) if event_id_match else ""

        if event_id == "4625":
            entry["eventType"] = "Failed User Logon (4625)"
            entry["severity"] = "HIGH"
            uname_match = re.search(r'TargetUserName="([^"]+)"', line)
            entry["username"] = uname_match.group(1) if uname_match else "unknown"
        elif event_id == "4624":
            entry["eventType"] = "Successful User Logon (4624)"
            entry["severity"] = "LOW"
        elif event_id == "4672":
            entry["eventType"] = "Special Privilege Logon (4672)"
            entry["severity"] = "HIGH"
        elif event_id == "1" or "ProcessCreate" in line:
            entry["eventType"] = "Process Creation (Sysmon 1)"
            entry["severity"] = "MEDIUM"
            img_match = re.search(r'Image="([^"]+)"', line) or re.search(r'Image=([^ ]+)', line)
            entry["processName"] = img_match.group(1).replace('"', '') if img_match else ""

    # Linux Syslog (sshd / sudo)
    elif "sudo:" in line or "sshd" in line:
        entry["eventType"] = "Sudo Command Execution" if "sudo:" in line else "SSH Session Event"
        entry["severity"] = "HIGH" if ("Failed" in line or "failure" in line.lower()) else "MEDIUM"
        user_match = re.search(r'user\s+([^ ]+)', line, re.IGNORECASE) or re.search(r'for\s+([^ ]+)', line, re.IGNORECASE)
        entry["username"] = user_match.group(1) if user_match else "root"

    # Web Server Logs (Apache/Nginx)
    elif '"GET' in line or '"POST' in line or '"PUT' in line or '"DELETE' in line:
        entry["eventType"] = "HTTP Web Request"
        if "UNION" in line or "<script>" in line or "../" in line:
            entry["severity"] = "CRITICAL"
        else:
            entry["severity"] = "LOW"
        path_match = re.search(r'"(GET|POST|PUT|DELETE)\s+([^\s]+)\s+HTTP', line)
        if path_match:
            entry["url"] = path_match.group(2)

    return entry

