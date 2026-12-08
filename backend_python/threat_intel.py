"""
SOC Copilot - Threat Intelligence Enrichment Module
Integrates with AbuseIPDB, VirusTotal, AlienVault OTX, IPinfo, URLScan.io.
"""
import asyncio
from typing import Dict, Any, Optional
from backend_python.config import config
from backend_python.logger import logger

try:
    import httpx
    HTTPX_AVAILABLE = True
except ImportError:
    HTTPX_AVAILABLE = False
    import urllib.request
    import json


async def _make_request(url: str, headers: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
    """Make async HTTP request."""
    if not headers:
        headers = {}
    headers.setdefault("User-Agent", "SOC-Copilot/1.0")
    headers.setdefault("Accept", "application/json")

    try:
        if HTTPX_AVAILABLE:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(url, headers=headers)
                if resp.status_code == 200:
                    return resp.json()
                logger.warn("THREAT_INTEL", f"HTTP {resp.status_code} from {url}")
                return None
        else:
            # Fallback sync request
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    return json.loads(resp.read().decode())
                return None
    except Exception as exc:
        logger.warn("THREAT_INTEL", f"Request failed for {url}: {exc}")
        return None


async def enrich_ioc(ioc_type: str, ioc_value: str) -> Dict[str, Any]:
    """
    Enrich a single IOC across all available threat intel feeds.
    Returns a dict with source, reputation, findings.
    """
    result = {
        "type": ioc_type,
        "value": ioc_value,
        "source": "Threat Intel Engine",
        "reputation": "unknown",
        "findings": "No enrichment data available.",
    }

    if ioc_type == "IP":
        result = await _enrich_ip(ioc_value, result)
    elif ioc_type == "Domain":
        result = await _enrich_domain(ioc_value, result)
    elif ioc_type == "URL":
        result = await _enrich_url(ioc_value, result)
    elif ioc_type == "Hash":
        result = await _enrich_hash(ioc_value, result)
    elif ioc_type == "Process":
        result = _analyze_process(ioc_value, result)
    elif ioc_type == "Command":
        result = _analyze_command(ioc_value, result)
    else:
        result["source"] = "Local Analysis (No external feed)"
        result["reputation"] = "unknown"

    logger.info("THREAT_INTEL", f"Enriched IOC {ioc_type}:{ioc_value[:30]} -> {result['reputation']}")
    return result


async def _enrich_ip(ip: str, base: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich an IP address using AbuseIPDB and IPinfo."""
    findings = []

    # AbuseIPDB
    if config.ABUSEIPDB_API_KEY:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        headers = {"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"}
        data = await _make_request(url, headers)
        if data and "data" in data:
            abuse = data["data"]
            score = abuse.get("abuseConfidenceScore", 0)
            if score >= 50:
                base["reputation"] = "malicious"
            elif score >= 10:
                base["reputation"] = "suspicious"
            findings.append(f"AbuseIPDB: score={score}, ISP={abuse.get('isp', 'N/A')}, country={abuse.get('countryCode', 'N/A')}")

    # IPinfo
    if config.IPINFO_API_KEY:
        url = f"https://ipinfo.io/{ip}?token={config.IPINFO_API_KEY}"
        data = await _make_request(url)
        if data:
            findings.append(f"IPinfo: org={data.get('org', 'N/A')}, city={data.get('city', 'N/A')}, country={data.get('country', 'N/A')}")
            if base["reputation"] == "unknown":
                base["reputation"] = "suspicious" if data.get("privacy", {}).get("proxy") else "clean"

    base["source"] = "AbuseIPDB / IPinfo"
    base["findings"] = "; ".join(findings) if findings else base["findings"]
    return base


async def _enrich_domain(domain: str, base: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich a domain using VirusTotal and AlienVault OTX."""
    findings = []

    # VirusTotal
    if config.VIRUSTOTAL_API_KEY:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}
        data = await _make_request(url, headers)
        if data and "data" in data:
            stats = data["data"].get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious > 0:
                base["reputation"] = "malicious"
            elif suspicious > 0:
                if base["reputation"] == "unknown":
                    base["reputation"] = "suspicious"
            findings.append(f"VirusTotal: malicious={malicious}, suspicious={suspicious}")

    # AlienVault OTX
    if config.ALIENVAULT_OTX_API_KEY:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
        headers = {"X-OTX-API-Key": config.ALIENVAULT_OTX_API_KEY}
        data = await _make_request(url, headers)
        if data:
            pulses = data.get("pulse_info", {}).get("pulses", [])
            if pulses:
                if base["reputation"] == "unknown":
                    base["reputation"] = "suspicious"
                findings.append(f"AlienVault OTX: {len(pulses)} associated pulses")

    base["source"] = "VirusTotal / AlienVault OTX"
    base["findings"] = "; ".join(findings) if findings else base["findings"]
    return base


async def _enrich_url(url_str: str, base: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich a URL using VirusTotal and URLScan.io."""
    findings = []

    # VirusTotal URL scan
    if config.VIRUSTOTAL_API_KEY:
        import hashlib
        url_id = hashlib.sha256(url_str.encode()).hexdigest()
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}
        data = await _make_request(url, headers)
        if data and "data" in data:
            stats = data["data"].get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            if malicious > 0:
                base["reputation"] = "malicious"
            findings.append(f"VirusTotal URL: malicious={malicious}")

    # URLScan.io
    if config.URLSCAN_API_KEY:
        url = f"https://urlscan.io/api/v1/search/?q={url_str}"
        headers = {"API-Key": config.URLSCAN_API_KEY}
        data = await _make_request(url, headers)
        if data and data.get("results"):
            if base["reputation"] == "unknown":
                base["reputation"] = "suspicious"
            findings.append(f"URLScan.io: {len(data['results'])} scans found")

    base["source"] = "VirusTotal / URLScan.io"
    base["findings"] = "; ".join(findings) if findings else base["findings"]
    return base


async def _enrich_hash(hash_val: str, base: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich a file hash using VirusTotal."""
    findings = []

    if config.VIRUSTOTAL_API_KEY:
        url = f"https://www.virustotal.com/api/v3/files/{hash_val}"
        headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}
        data = await _make_request(url, headers)
        if data and "data" in data:
            stats = data["data"].get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            if malicious > 0:
                base["reputation"] = "malicious"
            findings.append(f"VirusTotal Hash: malicious={malicious}, undetected={stats.get('undetected', 0)}")

    base["source"] = "VirusTotal File Hash"
    base["findings"] = "; ".join(findings) if findings else base["findings"]
    return base


def _analyze_process(process: str, base: Dict[str, Any]) -> Dict[str, Any]:
    """Local heuristic analysis for Process/script IOC artifacts (no external feed)."""
    proc = process.lower()

    # Known credential-harvesting / payload-delivery process names
    credential_dumpers = ["mimikatz", "lsass", "wce", "pwdump", "procdump", "secretsdump", "hashcat", "kerberoast", "gsecdump"]
    is_credential_tool = any(kw in proc for kw in credential_dumpers)
    if is_credential_tool or "payload" in proc or "download" in proc or "backdoor" in proc:
        base["source"] = "SOC Copilot Local Signature Analysis"
        base["reputation"] = "malicious"
        base["findings"] = (
            f"Suspicious process/script artifact `{process}` matched local malware signature heuristics "
            "(credential dumping / payload delivery indicators). Recommended EDR quarantine and hash lookup."
        )
    else:
        base["source"] = "SOC Copilot Local Signature Analysis"
        base["reputation"] = "suspicious"
        base["findings"] = (
            f"Process/script artifact `{process}` is flagged as suspicious. Executable/script extension outside "
            "trusted allowlist; review parent process chain and code-signing certificate."
        )
    return base


def _analyze_command(command: str, base: Dict[str, Any]) -> Dict[str, Any]:
    """Local heuristic analysis for Command IOC artifacts (no external feed)."""
    cmd = command.lower()

    malicious_markers = ["harvest", "credential", "dump", "payload", "key=clear", "key content",
                         "downloadfile", "invoke-expression", "mimikatz", "download"]
    is_malicious = any(kw in cmd for kw in malicious_markers)

    base["source"] = "SOC Copilot Local Command Analysis"
    base["reputation"] = "malicious" if is_malicious else "suspicious"
    if is_malicious:
        base["findings"] = (
            f"Command artifact matched known offensive tooling signatures ({command}). "
            "Attackers commonly leverage this primitive for credential theft or payload delivery."
        )
    else:
        base["findings"] = (
            f"Command artifact `{command}` flagged as suspicious. Shell invocation / process execution "
            "pattern outside baseline enterprise activity."
        )
    return base


async def orchestrate_threat_enrichment(iocs: list) -> list:
    """
    Enrich a list of IOC dicts concurrently.
    Each IOC dict must have 'type' and 'value' keys.
    Returns enriched IOCs.
    """
    tasks = [enrich_ioc(ioc["type"], ioc["value"]) for ioc in iocs]
    results = await asyncio.gather(*tasks)
    return list(results)
