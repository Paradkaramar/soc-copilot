"""
SOC Copilot - Endpoint Agent File Metadata Collector
=====================================================
Collects rich, structured metadata for an intercepted download so the
backend investigation pipeline has everything it needs for static analysis,
threat intelligence, and Grok AI risk scoring.

Collects:
    - File name, extension, size
    - SHA-256 / SHA-1 / MD5 hashes
    - MIME type (extension + magic-byte detection)
    - Digital signature status / publisher (Authenticode on Windows)
    - Creation / last-write timestamps
    - Download source (domain/URL when derivable from path or env)
    - Browser attribution (best-effort from recent history dirs)
    - User and hostname

Security design:
    - Analysis is read-only; the file is never opened for execution
    - Large files are rejected up-front by the caller via max_size guard
    - Hash streaming avoids loading the entire file into memory
    - All timestamps are normalized to ISO-8601 UTC
"""
from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

IS_WINDOWS = platform.system() == "Windows"


@dataclass
class FileMetadata:
    """Structured metadata for an intercepted download."""

    file_name: str
    extension: str
    size: int
    sha256: str
    sha1: str
    md5: str
    mime_type: str
    signature_status: str = "NotChecked"
    publisher: Optional[str] = None
    creation_time: Optional[str] = None
    last_write_time: Optional[str] = None
    download_source: Optional[str] = None
    browser: Optional[str] = None
    user: Optional[str] = None
    hostname: str = field(default_factory=platform.node)
    path: Optional[str] = None
    file_type: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        """Serialize metadata to a JSON-safe dict."""
        return asdict(self)

    @property
    def short_sha256(self) -> str:
        """Return a first-16 hex short hash for display/logging."""
        return self.sha256[:16] if self.sha256 else ""


def collect_file_metadata(
    file_path: str,
    *,
    download_source: Optional[str] = None,
    browser: Optional[str] = None,
) -> FileMetadata:
    """
    Collect comprehensive metadata for a file that has been intercepted.

    Args:
        file_path: Absolute path to the intercepted file.
        download_source: Optional known source (e.g. URL/domain from caller).
        browser: Optional known browser attribution.

    Returns:
        FileMetadata with hashes, signature, timestamps, and attribution.
    """
    path = Path(file_path).resolve()
    file_name = path.name
    extension = path.suffix.lower()
    size = path.stat().st_size if path.is_file() else 0

    sha256, sha1, md5 = _compute_hashes(path)
    mime_type, file_type = _detect_mime(path)

    signature_status, publisher = _check_authenticode(path)

    creation_time = _ts_iso(path.stat().st_ctime) if path.exists() else None
    last_write_time = _ts_iso(path.stat().st_mtime) if path.exists() else None

    if download_source is None:
        download_source = _guess_download_source(path)

    if browser is None:
        browser = _guess_browser()

    return FileMetadata(
        file_name=file_name,
        extension=extension,
        size=size,
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        mime_type=mime_type,
        signature_status=signature_status,
        publisher=publisher,
        creation_time=creation_time,
        last_write_time=last_write_time,
        download_source=download_source,
        browser=browser,
        user=_current_user(),
        hostname=platform.node(),
        path=str(path),
        file_type=file_type,
    )


def _compute_hashes(path: Path) -> Tuple[str, str, str]:
    """Stream a file to compute SHA-256, SHA-1, and MD5 without reloading memory."""
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1 << 16)
                if not chunk:
                    break
                sha256.update(chunk)
                sha1.update(chunk)
                md5.update(chunk)
    except OSError:
        return "", "", ""
    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest()


def _detect_mime(path: Path) -> Tuple[str, Optional[str]]:
    """Detect MIME type via extension and lightweight magic-byte sniffing."""
    mime, _ = mimetypes.guess_type(str(path))
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        head = b""

    magic_map = {
        b"MZ": ("application/x-msdownload", "Windows executable (PE)"),
        b"\x7fELF": ("application/x-executable", "Linux ELF executable"),
        b"%PDF": ("application/pdf", "PDF document"),
        b"\x89PNG": ("image/png", "PNG image"),
        b"\xff\xd8\xff": ("image/jpeg", "JPEG image"),
        b"PK\x03\x04": ("application/zip", "ZIP archive"),
        b"GIF8": ("image/gif", "GIF image"),
    }
    for magic, (m, labeled) in magic_map.items():
        if head.startswith(magic):
            file_type = labeled
            if mime is None or mime == "application/octet-stream":
                mime = m
            return mime, file_type

    # Archive magic fallbacks
    if head[:7] == b"7z\xbc\xaf\x27\x1c":
        return "application/x-7z-compressed", "7-Zip archive"
    if head[:4] == b"Rar!":
        return "application/vnd.rar", "RAR archive"

    if mime is None:
        return "application/octet-stream", None
    return mime, None


def _check_authenticode(path: Path) -> Tuple[str, Optional[str]]:
    """
    Verify the Authenticode signature on Windows via PowerShell, returning
    (status, publisher). Gracefully degrades to ("NotSigned", None) when the
    verification utility is unavailable or on non-Windows.
    """
    if not IS_WINDOWS:
        return "NotChecked", None
    try:
        from ctypes import windll  # noqa: F401  (ensures Windows runtime)

        escaped = str(path).replace("'", "''")
        script = (
            "$sig = Get-AuthenticodeSignature -FilePath '" + escaped + "'; "
            "$sig.Status; "
            "if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        lines = [ln.strip() for ln in proc.stdout.strip().splitlines() if ln.strip()]
        if not lines:
            return "NotSigned", None
        status = lines[0]
        publisher = lines[1] if len(lines) > 1 else None
        return status, publisher
    except Exception:
        return "NotChecked", None


def _guess_download_source(path: Path) -> Optional[str]:
    """Best-effort download-source attribution from the path or a sidecar."""
    # If the browser wrote an accompanying .crdownload/.partial, infer from parent.
    parent = path.parent.name.lower()
    if parent in ("downloads", "download", "téléchargements", "downloads\\"):
        # Nothing reliable; return generic source marker.
        return "local_download"
    # Try to read a sidecar URL marker written by the watcher.
    marker = path.with_name(path.name + ".source")
    if marker.is_file():
        try:
            text = marker.read_text(encoding="utf-8", errors="replace").strip()
            if text.startswith(("http://", "https://")):
                return text
        except OSError:
            pass
    return None


def _guess_browser() -> Optional[str]:
    """Best-effort browser attribution from running processes (Windows)."""
    if not IS_WINDOWS:
        return None
    try:
        import subprocess
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Get-Process | Where-Object { $_.Path -like '*\\Program Files\\*\\chrome.exe' -or "
             "$_.Path -like '*\\Program Files\\*\\msedge.exe' -or "
             "$_.Path -like '*\\Program Files\\Mozilla Firefox\\firefox.exe' } | "
             "Select-Object -ExpandProperty ProcessName -Unique"],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=0x08000000,
        )
        names = [ln.strip() for ln in out.stdout.strip().splitlines() if ln.strip()]
        if names:
            return ", ".join(names[:3])
    except Exception:
        pass
    return None


def _current_user() -> Optional[str]:
    """Return the current OS user."""
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return os.getenv("USERNAME") or os.getenv("USER")


def _ts_iso(ts: float) -> Optional[str]:
    """Convert a POSIX timestamp to ISO-8601 UTC string."""
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        return None

