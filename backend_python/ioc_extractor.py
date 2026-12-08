"""
SOC Copilot - IOC Extraction Engine
Regex-based extraction of IPs, URLs, Domains, Hashes, Emails, Processes, and Commands from log text.
"""
import re
from typing import List, Dict, Any, Set, Tuple
from backend_python.logger import logger

# IOC type literal
IOC_TYPE_IP = "IP"
IOC_TYPE_HASH = "Hash"
IOC_TYPE_URL = "URL"
IOC_TYPE_DOMAIN = "Domain"
IOC_TYPE_EMAIL = "Email"
IOC_TYPE_PROCESS = "Process"
IOC_TYPE_COMMAND = "Command"

IOC_TYPES = [IOC_TYPE_IP, IOC_TYPE_HASH, IOC_TYPE_URL, IOC_TYPE_DOMAIN, IOC_TYPE_EMAIL, IOC_TYPE_PROCESS, IOC_TYPE_COMMAND]

# Allowed real-world TLDs (allowlist avoids false positives like powershell.exe / payload.exe / system.net.webclient)
TLD_ALLOWLIST = {
    "com", "net", "org", "edu", "gov", "mil", "io", "co", "uk", "de", "fr",
    "ru", "cn", "in", "xyz", "info", "biz", "me", "tv", "ai", "dev", "app",
    "online", "site", "tech", "store", "cloud", "host",
}

# Suspicious executable / script file extensions treated as Process IOCs
PROCESS_EXTENSIONS = [r"exe", r"bat", r"ps1", r"vbs", r"js", r"jse", r"wsf", r"scr", r"pif", r"com", r"dll", r"jar", r"hta", r"lnk", r"reg", r"cpl", r"msi", r"sys"]
PROCESS_RE = re.compile(r"\b[a-zA-Z0-9_\-]{1,60}\.(?:%s)\b" % "|".join(PROCESS_EXTENSIONS), re.IGNORECASE)

# Suspicious commands & batch signatures commonly used by malware / attackers
COMMAND_SIGNATURES = [
    (re.compile(r"netsh\s+wlan\s+show\s+(?:profile|profiles)", re.IGNORECASE), "Wi-Fi Credential Harvesting"),
    (re.compile(r"Invoke-Expression", re.IGNORECASE), "PowerShell Expression Invocation"),
    (re.compile(r"DownloadFile", re.IGNORECASE), "File Download Primitive"),
    (re.compile(r"IEX\s*\(", re.IGNORECASE), "Inline PowerShell Execution (IEX)"),
    (re.compile(r"mimikatz", re.IGNORECASE), "Credential-Dumping Utility"),
    (re.compile(r"schtasks\s+/create", re.IGNORECASE), "Persistence via Scheduled Task"),
    (re.compile(r"reg\s+add[^\n]*(?:run|startup)", re.IGNORECASE), "Persistence via Registry Run Key"),
    (re.compile(r"certutil\s+-urlcache", re.IGNORECASE), "Web Download via certutil"),
    (re.compile(r"bitsadmin[^\n]*(?:transfer|/download)", re.IGNORECASE), "File Transfer via BITSAdmin"),
    (re.compile(r"(?:key content|key=clear)", re.IGNORECASE), "Plaintext Key Disclosure"),
    (re.compile(r"wget", re.IGNORECASE), "Remote Payload Retrieval (wget)"),
    (re.compile(r"curl[^\n]*(?:-o|--output|\s-k\s)", re.IGNORECASE), "Remote Payload Retrieval (curl)"),
    (re.compile(r"whoami\s*/all", re.IGNORECASE), "Post-Exploitation Recon (whoami /all)"),
    (re.compile(r"rundll32", re.IGNORECASE), "Rundll32 Execution"),
    (re.compile(r"(?:cmd|cmd\.exe)\s+/c", re.IGNORECASE), "Command Shell Invocation"),
]

# PowerShell-style command line capture (bounded, then sliced to 200 chars)
POWERSHELL_RE = re.compile(r"powershell(?:\.exe)?[\s\S]{0,200}?-?c(?:ommand)?", re.IGNORECASE)


def extract_iocs(raw_text: str) -> List[Dict[str, str]]:
    """
    Extract Indicators of Compromise from raw text.
    Supports: IP, Hash (MD5/SHA256), URL, Domain, Email, Process, Command.
    Returns list of {type, value} dictionaries.
    """
    iocs: List[Dict[str, str]] = []
    seen: Set[str] = set()

    def add_ioc(ioc_type: str, value: str):
        key = f"{ioc_type}:{value}"
        if key not in seen:
            seen.add(key)
            iocs.append({"type": ioc_type, "value": value})

    # 1. IP Addresses (exclude private/internal ranges)
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    for ip in re.findall(ip_pattern, raw_text):
        if not ip.startswith("127.") and not ip.startswith("192.168.") \
           and not ip.startswith("10.") and ip != "0.0.0.0" \
           and ip != "255.255.255.255":
            add_ioc(IOC_TYPE_IP, ip)

    # 2. SHA256 Hashes (64 hex chars)
    for sha in re.findall(r'\b[a-fA-F0-9]{64}\b', raw_text):
        add_ioc(IOC_TYPE_HASH, sha)

    # 3. MD5 Hashes (32 hex chars, not overlapping with SHA256)
    for md5 in re.findall(r'\b[a-fA-F0-9]{32}\b', raw_text):
        add_ioc(IOC_TYPE_HASH, md5)

    # 4. URLs
    url_pattern = r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&//=]*)'
    urls = re.findall(url_pattern, raw_text, re.IGNORECASE)
    for url in urls:
        add_ioc(IOC_TYPE_URL, url)
        # Extract domain from URL
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            if parsed.hostname and parsed.hostname != "localhost":
                add_ioc(IOC_TYPE_DOMAIN, parsed.hostname)
        except Exception:
            pass

    # 5. Domains (standalone — only real TLD allowlist, avoiding filename false positives)
    domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:' + "|".join(TLD_ALLOWLIST) + r')\b'
    for domain in re.findall(domain_pattern, raw_text, re.IGNORECASE):
        # Skip if it's likely part of a URL (already captured above)
        if "://" in raw_text and domain in raw_text.split("://")[-1].split("/")[0]:
            continue
        # Skip CamelCase namespace/class references like System.Net, System.IO,
        # Microsoft.Win32, etc. (real domains are typically lowercase labels)
        if any(seg[0].isupper() for seg in domain.split(".") if seg):
            continue
        cleaned = domain.lower()
        if cleaned.startswith("www."):
            cleaned = cleaned[4:]
        add_ioc(IOC_TYPE_DOMAIN, cleaned)

    # 6. Email addresses
    email_pattern = r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'
    for email in re.findall(email_pattern, raw_text):
        # Only keep emails whose TLD is in the allowlist (or well-known email TLD variants)
        domain_part = email.split("@")[-1]
        tld = domain_part.rsplit(".", 1)[-1].lower()
        if tld in TLD_ALLOWLIST or tld in {"email", "io", "ai"}:
            add_ioc(IOC_TYPE_EMAIL, email.lower())

    # 7. Suspicious Process / File names (executables, scripts, DLLs)
    from urllib.parse import urlparse as _urlparse
    hostnames = []
    for u in urls:
        try:
            h = _urlparse(u).hostname
            if h:
                hostnames.append(h.lower())
        except Exception:
            pass
    for proc in PROCESS_RE.findall(raw_text):
        proc_lower = proc.lower()
        # Skip only if this is actually the URL hostname (e.g. evil-server.com inside http://evil-server.com/...)
        if any(proc_lower == h or proc_lower.endswith("." + h) for h in hostnames if h):
            continue
        add_ioc(IOC_TYPE_PROCESS, proc_lower)

    # 8. Suspicious Commands & batch signatures
    for sig_re, label in COMMAND_SIGNATURES:
        for m in sig_re.findall(raw_text):
            # Give a contextual label, slice matched command to keep it readable
            snippet = trim_match(raw_text, sig_re)
            add_ioc(IOC_TYPE_COMMAND, f"{label}: {snippet}")

    logger.info("IOC_EXTRACTOR", f"Extracted {len(iocs)} unique IOCs from raw text")
    return iocs


def trim_match(raw_text: str, pattern: re.Pattern, max_len: int = 200) -> str:
    """
    Extract the matched substring from raw_text (first match) and trim it.
    """
    m = pattern.search(raw_text)
    if not m:
        return ""
    snippet = m.group(0).strip()
    if len(snippet) > max_len:
        snippet = snippet[:max_len]
    return snippet

