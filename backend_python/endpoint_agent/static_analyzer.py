"""
SOC Copilot - Static File Analyzer
Enterprise-grade static analysis for downloaded files before execution.

Provides:
    - SHA-256 / SHA-1 / MD5 hashing for IOC correlation
    - PE (Portable Executable) header parsing and section enumeration
    - Digital signature status extraction (Authenticode)
    - Suspicious string / import / entropy heuristics
    - MIME-type and extension validation

Security design:
    - All analysis is read-only; files are never executed
    - Path traversal is prevented through strict path canonicalization
    - File size limits prevent resource exhaustion (zip-bomb / huge-file DoS)
    - Structured audit trail is emitted for every analysis event
"""
from __future__ import annotations

import hashlib
import math
import mimetypes
import os
import re
import struct
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend_python.logger import logger

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Cap analysis size to 64 MB to prevent resource exhaustion on large binaries.
MAX_ANALYSIS_SIZE_BYTES = 64 * 1024 * 1024

# Entropy threshold above which a PE section is considered packed/encrypted.
PACKED_ENTROPY_THRESHOLD = 7.0

# Maximum number of suspicious strings to capture per analysis.
MAX_SUSPICIOUS_STRINGS = 50

# Extensions that are considered executable or script-launching on Windows.
EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".bat", ".cmd",
    ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msi",
    ".msp", ".mst", ".hta", ".cpl", ".jar", ".lnk", ".reg",
}

# Embedded malicious indicators scanned during static analysis.
MALICIOUS_PATTERNS = [
    # PowerShell download / execution primitives
    re.compile(rb"(?i)invoke-expression"),
    re.compile(rb"(?i)iex\s*\("),
    re.compile(rb"(?i)downloadfile"),
    re.compile(rb"(?i)(new-object)\s+net\.webclient"),
    re.compile(rb"(?i)executionpolicy\s+bypass"),
    re.compile(rb"(?i)windowstyle\s+hidden"),
    re.compile(rb"(?i)start-process"),
    re.compile(rb"(?i)bitsadmin"),
    re.compile(rb"(?i)certutil\s+-urlcache"),
    re.compile(rb"(?i)schtasks\s*/create"),
    re.compile(rb"(?i)reg\s+add"),
    # Credential theft primitives
    re.compile(rb"(?i)mimikatz"),
    re.compile(rb"(?i)sekurlsa"),
    re.compile(rb"(?i)wlan\s+show\s+profile.*key=clear"),
    re.compile(rb"(?i)gsecdump"),
    re.compile(rb"(?i)procdump.*lsass"),
    # Reverse shell / C2 primitives
    re.compile(rb"(?i)reverse\s*shell"),
    re.compile(rb"(?i)bind\s*shell"),
    re.compile(rb"(?i)/bin/sh\s+-i"),
    re.compile(rb"(?i)cmd\.exe\s+/c\s+.*nc\s+"),
    # Anti-forensics
    re.compile(rb"(?i)timestomp"),
    re.compile(rb"(?i)alternate\s*data\s*stream"),
    re.compile(rb"(?i)vssadmin\s+delete\s+shadows"),
    re.compile(rb"(?i)bcdedit.*recoveryenabled\s+no"),
    re.compile(rb"(?i)wevtutil\s+cl\s+"),
]


@dataclass
class StaticAnalysisResult:
    """Structured result of a static file analysis operation."""
    file_path: str
    file_name: str
    file_size: int
    sha256: str
    sha1: str
    md5: str
    mime_type: str
    extension: str
    is_executable: bool
    pe_info: Optional[Dict[str, Any]] = None
    signature_status: str = "NotSigned"
    signature_issuer: Optional[str] = None
    entropy: float = 0.0
    suspicious_strings: List[str] = field(default_factory=list)
    malicious_pattern_matches: List[str] = field(default_factory=list)
    packed_likely: bool = False
    risk_flags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the analysis result to a JSON-safe dict."""
        return asdict(self)

    @property
    def is_suspicious(self) -> bool:
        """Quick triage flag: any risk flag, pattern match, or packed heuristic."""
        return bool(self.risk_flags or self.malicious_pattern_matches or self.packed_likely)


def _safe_read_chunks(file_path: Path, chunk_size: int = 65536) -> Iterable[bytes]:
    """Yield file chunks up to the configured analysis size limit."""
    total = 0
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ANALYSIS_SIZE_BYTES:
                raise ValueError(
                    f"File exceeds analysis size limit of {MAX_ANALYSIS_SIZE_BYTES} bytes"
                )
            yield chunk


def _compute_hashes(file_path: Path) -> Tuple[str, str, str]:
    """Compute SHA-256, SHA-1, and MD5 digests of the target file."""
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    for chunk in _safe_read_chunks(file_path):
        sha256.update(chunk)
        sha1.update(chunk)
        md5.update(chunk)
    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest()


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of the given byte payload (0.0 - 8.0)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def _extract_pe_info(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse PE headers and section table from raw bytes (no full unpacking)."""
    if len(data) < 64:
        return None
    # Check MZ header
    if data[0:2] != b"MZ":
        return None
    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 6 > len(data):
            return None
        # Check PE signature
        if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            return None
        machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
        num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
        timestamp = struct.unpack_from("<I", data, pe_offset + 8)[0]
        characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]

        # Parse section headers (fixed offset after optional header)
        sections: List[Dict[str, Any]] = []
        section_offset = pe_offset + 24 + 224
        try:
            for idx in range(min(num_sections, 96)):
                base = section_offset + idx * 40
                if base + 40 > len(data):
                    break
                name = data[base:base + 8].rstrip(b"\x00").decode("ascii", errors="replace")
                virtual_size = struct.unpack_from("<I", data, base + 8)[0]
                raw_size = struct.unpack_from("<I", data, base + 16)[0]
                raw_ptr = struct.unpack_from("<I", data, base + 20)[0]
                section_data = data[raw_ptr:raw_ptr + raw_size] if raw_ptr + raw_size <= len(data) else b""
                entropy = _shannon_entropy(section_data)
                sections.append({
                    "name": name,
                    "virtual_size": virtual_size,
                    "raw_size": raw_size,
                    "entropy": round(entropy, 4),
                    "packed_likely": entropy > PACKED_ENTROPY_THRESHOLD,
                })
        except (struct.error, IndexError):
            pass

        machine_names = {
            0x014C: "x86 (I386)",
            0x8664: "x64 (AMD64)",
            0xAA64: "ARM64",
            0x01C0: "ARM",
        }
        return {
            "machine": machine_names.get(machine, f"0x{machine:04X}"),
            "num_sections": num_sections,
            "timestamp": timestamp,
            "characteristics": hex(characteristics),
            "sections": sections,
        }
    except (struct.error, IndexError) as exc:
        logger.debug("STATIC_ANALYZER", f"PE parse failed: {exc}")
        return None


def _check_digital_signature(file_path: Path) -> Tuple[str, Optional[str]]:
    """
    Check Authenticode signature using PowerShell on Windows.
    Gracefully degrades to "NotSigned" when the verification utility is unavailable.
    """
    if os.name != "nt":
        return "NotSigned", None
    try:
        escaped_path = str(file_path).replace("'", "''")
        script = (
            "$sig = Get-AuthenticodeSignature -FilePath "
            f"'{escaped_path}'; "
            "$sig.Status; if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        lines = [line.strip() for line in proc.stdout.strip().splitlines() if line.strip()]
        if not lines:
            return "NotSigned", None
        status = lines[0]
        issuer = lines[1] if len(lines) > 1 else None
        return status, issuer
    except Exception as exc:
        logger.warn("STATIC_ANALYZER", f"Signature check unavailable: {exc}")
        return "NotSigned", None


def _detect_mime_type(file_path: Path) -> str:
    """Detect MIME type using mimetypes and a minimal magic-byte fallback."""
    guess, _ = mimetypes.guess_type(str(file_path))
    if guess:
        return guess
    # Minimal magic-byte sniffing
    try:
        with open(file_path, "rb") as fh:
            head = fh.read(8)
        if head[:2] == b"MZ":
            return "application/x-msdownload"
        if head[:4] == b"\x7fELF":
            return "application/x-executable"
        if head[:4] == b"%PDF":
            return "application/pdf"
        if head[:4] == b"\x89PNG":
            return "image/png"
        if head[:3] == b"\xff\xd8\xff":
            return "image/jpeg"
        if head[:4] == b"PK\x03\x04":
            return "application/zip"
    except Exception:
        pass
    return "application/octet-stream"


def _scan_suspicious_content(data: bytes) -> Tuple[List[str], List[str]]:
    """
    Scan file content for embedded malicious patterns.
    Returns (suspicious_strings, malicious_pattern_matches).
    """
    suspicious_strings: List[str] = []
    pattern_matches: List[str] = []

    # Regex pattern matches
    for pattern in MALICIOUS_PATTERNS:
        match = pattern.search(data)
        if match:
            snippet = match.group(0).decode("ascii", errors="replace")[:80]
            if snippet not in pattern_matches:
                pattern_matches.append(snippet)

    # Extract printable suspicious-looking strings (URLs, IPs, base64 blobs)
    ascii_strings = re.findall(rb"[\x20-\x7e]{6,}", data)
    for raw in ascii_strings[:4096]:
        text = raw.decode("ascii", errors="replace")
        lowered = text.lower()
        if (
            "http://" in lowered
            or "https://" in lowered
            or "powershell" in lowered
            or "cmd.exe" in lowered
            or "certutil" in lowered
            or "net user" in lowered
            or "wmic" in lowered
            or re.search(r"\d{1,3}(?:\.\d{1,3}){3}", text)
        ):
            if text[:120] not in suspicious_strings:
                suspicious_strings.append(text[:120])
        if len(suspicious_strings) >= MAX_SUSPICIOUS_STRINGS:
            break

    return suspicious_strings, pattern_matches


def analyze_file(file_path: str) -> StaticAnalysisResult:
    """
    Perform a complete static analysis of the target file.

    Args:
        file_path: Absolute or relative path to the file to analyze.

    Returns:
        StaticAnalysisResult with hashes, PE info, signature status,
        entropy, malicious pattern matches, and risk flags.
    """
    path = Path(file_path).resolve()
    logger.info("STATIC_ANALYZER", f"Beginning static analysis: {path.name}", {"path": str(path)})

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    file_size = path.stat().st_size
    if file_size > MAX_ANALYSIS_SIZE_BYTES:
        raise ValueError(
            f"File {path.name} exceeds analysis size limit of {MAX_ANALYSIS_SIZE_BYTES} bytes"
        )

    sha256, sha1, md5 = _compute_hashes(path)
    mime_type = _detect_mime_type(path)
    extension = path.suffix.lower()
    is_executable = extension in EXECUTABLE_EXTENSIONS or mime_type in {
        "application/x-msdownload",
        "application/x-executable",
    }

    # Read limited full content for entropy and pattern scanning
    data = b""
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_ANALYSIS_SIZE_BYTES)
    except OSError as exc:
        logger.error("STATIC_ANALYZER", f"Failed to read file content: {exc}", {"path": str(path)})
        raise

    pe_info = _extract_pe_info(data) if mime_type in {"application/x-msdownload", "application/octet-stream"} else None
    total_entropy = _shannon_entropy(data)
    suspicious_strings, pattern_matches = _scan_suspicious_content(data)
    signature_status, signature_issuer = _check_digital_signature(path)

    risk_flags: List[str] = []
    packed_sections = False
    if pe_info and pe_info.get("sections"):
        packed_sections = any(section.get("packed_likely", False) for section in pe_info["sections"])
        if packed_sections:
            risk_flags.append("PACKED_PE_SECTION")

    if total_entropy > PACKED_ENTROPY_THRESHOLD:
        risk_flags.append("HIGH_ENTROPY")

    if signature_status not in ("Valid", "ValidHash") and is_executable and file_size > 0:
        risk_flags.append("UNSIGNED_EXECUTABLE")

    if suspicious_strings:
        risk_flags.append("SUSPICIOUS_STRINGS")

    if pattern_matches:
        risk_flags.append("MALICIOUS_PATTERN_MATCH")

    result = StaticAnalysisResult(
        file_path=str(path),
        file_name=path.name,
        file_size=file_size,
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        mime_type=mime_type,
        extension=extension,
        is_executable=is_executable,
        pe_info=pe_info,
        signature_status=signature_status,
        signature_issuer=signature_issuer,
        entropy=round(total_entropy, 4),
        suspicious_strings=suspicious_strings,
        malicious_pattern_matches=pattern_matches,
        packed_likely=packed_sections,
        risk_flags=risk_flags,
    )

    logger.info(
        "STATIC_ANALYZER",
        f"Static analysis complete: {path.name} sha256={sha256[:16]}... "
        f"entropy={round(total_entropy, 2)} flags={len(risk_flags)} patterns={len(pattern_matches)}",
        {
            "file_name": path.name,
            "sha256": sha256[:16],
            "entropy": round(total_entropy, 4),
            "risk_flags": risk_flags,
            "signature_status": signature_status,
        },
    )
    return result

