"""
SOC Copilot - Report Generator Module
Generates downloadable HTML incident reports.
"""
from typing import List, Dict, Any
from backend_python.logger import logger


def generate_html_report(incident: Dict[str, Any]) -> str:
    """
    Generate a professionally styled HTML incident report.
    Returns HTML string ready for download or print.
    """
    iocs = incident.get("iocs", [])
    mitre_mappings = incident.get("mitreMappings", [])
    timeline = incident.get("timeline", [])
    triage = incident.get("triageDetails", {})
    risk_score = incident.get("riskScore", 0)
    incident_id = incident.get("id", "N/A")
    title = incident.get("title", "N/A")

    ioc_rows = ""
    for ioc in iocs:
        rep = ioc.get("reputation", "unknown").upper()
        badge_map = {"MALICIOUS": "badge-malicious", "SUSPICIOUS": "badge-suspicious", "CLEAN": "badge-clean"}
        badge_css = badge_map.get(rep, "")
        ioc_rows += f"""
            <tr>
                <td><strong>{ioc.get('type', '')}</strong></td>
                <td><code>{ioc.get('value', '')}</code></td>
                <td>{ioc.get('source', '')}</td>
                <td><span class="badge {badge_css}">{rep}</span></td>
                <td>{ioc.get('findings', '')}</td>
            </tr>"""

    mitre_rows = ""
    for m in mitre_mappings:
        mitre_rows += f"""
            <tr>
                <td><strong>{m.get('tactic', '')}</strong></td>
                <td><code>{m.get('technique', '')}</code></td>
                <td>{m.get('evidence', '')}</td>
                <td>{m.get('confidence', 80)}%</td>
            </tr>"""

    timeline_rows = ""
    for evt in timeline:
        timeline_rows += f"""
            <tr>
                <td><code>{evt.get('timestamp', '')}</code></td>
                <td>{evt.get('event', '')}</td>
                <td><strong>{evt.get('severity', '')}</strong></td>
                <td><code>{evt.get('source', '')}</code></td>
                <td>{evt.get('details', '')}</td>
            </tr>"""

    severity = triage.get("severity", "HIGH")
    is_crit = severity in ("CRITICAL", "HIGH")
    sev_badge = "badge-critical" if is_crit else "badge-suspicious"

    html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>SOC COPILOT REPORT: {incident_id}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f3f4f6; color: #111827; margin: 0; padding: 40px; }}
        .container {{ max-width: 900px; margin: 0 auto; background: #fff; padding: 50px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.05); border-top: 6px solid #10b981; }}
        .header-subtitle {{ font-size: 14px; text-transform: uppercase; letter-spacing: 0.1em; color: #6b7280; font-family: monospace; }}
        .header-title {{ font-size: 28px; font-weight: bold; margin: 5px 0; color: #111827; }}
        .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; border-bottom: 2px solid #e5e7eb; padding-bottom: 25px; margin: 25px 0; }}
        .grid-item {{ font-size: 13px; font-family: monospace; }}
        .grid-label {{ color: #6b7280; font-weight: bold; }}
        .grid-value {{ color: #111827; font-weight: bold; margin-top: 3px; }}
        .section {{ font-size: 18px; font-weight: bold; border-bottom: 2px solid #e5e7eb; padding-bottom: 8px; margin-top: 40px; margin-bottom: 15px; color: #064e3b; text-transform: uppercase; }}
        table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
        th, td {{ border: 1px solid #e5e7eb; padding: 12px; text-align: left; font-size: 13px; }}
        th {{ background: #f9fafb; font-weight: bold; color: #374151; }}
        .badge {{ display: inline-block; padding: 2px 8px; font-size: 10px; font-weight: bold; border-radius: 4px; font-family: monospace; }}
        .badge-malicious {{ background: #fee2e2; color: #b91c1c; }}
        .badge-suspicious {{ background: #fef3c7; color: #d97706; }}
        .badge-clean {{ background: #d1fae5; color: #065f46; }}
        .badge-critical {{ background: #ef4444; color: #fff; }}
        .footer {{ margin-top: 60px; font-size: 11px; text-align: center; color: #9ca3af; font-family: monospace; border-top: 1px solid #e5e7eb; padding-top: 20px; }}
        p, li {{ line-height: 1.6; font-size: 14px; color: #374151; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header-subtitle">SOC COPILOT SECURE THREAT INTELLIGENCE REPORT</div>
        <div class="header-title">INCIDENT INVESTIGATION SUMMARY</div>
        <div class="grid">
            <div class="grid-item">
                <div class="grid-label">INCIDENT ID</div>
                <div class="grid-value">{incident_id}</div>
            <div class="grid-item">
                <div class="grid-label">CLASSIFICATION</div>
                <div class="grid-value">SEC-STRICT | PROPRIETARY</div>
            <div class="grid-item">
                <div class="grid-label">RISK SCORE</div>
                <div class="grid-value" style="color:#ef4444;font-size:18px;">{risk_score}/100</div>
            <div class="grid-item">
                <div class="grid-label">SEVERITY</div>
                <div class="grid-value"><span class="badge {sev_badge}">{severity}</span></div>
        </div>

        <div class="section">1. Executive Summary</div>
        <p>On <strong>{triage.get('reportDate', 'the reported date')}</strong>, the AI multi-agent framework identified active cyber attacks targeting production assets. The incident <strong>"{title}"</strong> has been analyzed. This report outlines timeline indicators, threat context, and remediation guidelines.</p>

        <div class="section">2. Threat Intelligence Indicators (IOCs)</div>
        <table>
            <thead><tr><th>Type</th><th>Value</th><th>Source</th><th>Reputation</th><th>Findings</th></tr></thead>
            <tbody>{ioc_rows if ioc_rows else '<tr><td colspan="5">No IOCs enriched.</td></tr>'}</tbody>
        </table>

        <div class="section">3. MITRE ATT&CK Mapping</div>
        <table>
            <thead><tr><th>Tactic</th><th>Technique</th><th>Evidence</th><th>Confidence</th></tr></thead>
            <tbody>{mitre_rows if mitre_rows else '<tr><td colspan="4">No MITRE mappings available.</td></tr>'}</tbody>
        </table>

        <div class="section">4. Incident Timeline</div>
        <table>
            <thead><tr><th>Timestamp</th><th>Event</th><th>Severity</th><th>Source</th><th>Details</th></tr></thead>
            <tbody>{timeline_rows if timeline_rows else '<tr><td colspan="5">No timeline entries.</td></tr>'}</tbody>
        </table>

        <div class="section">5. Remediation Actions</div>
        <ul>
            <li><strong>Network Control:</strong> Block all inbound/outbound connections to C2 servers.</li>
            <li><strong>Credential Roll:</strong> Force password reset for all affected accounts.</li>
            <li><strong>EDR Deployment:</strong> Deploy Sigma/YARA rules to endpoints immediately.</li>
        </ul>

        <div class="footer">
            Generated by SOC Copilot Multi-Agent Core at {datetime.utcnow().isoformat()}Z | Lead Security Team Copy
        </div>
</body>
</html>"""

    logger.info("REPORT_GEN", f"Generated HTML report for incident {incident_id}")
    return html


from datetime import datetime
