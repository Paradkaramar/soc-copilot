"""
SOC Copilot - ClamAV Scanner
Enterprise-grade antivirus scanning using ClamAV daemon (clamd) or binary.

Provides:
    - Virus signature scanning via clamd socket (preferred)
    - Fallback to clamscan binary when the daemon is unavailable
    - Graceful degradation when neither is installed
    - Scan result normalization across both backends

Security design:
    - Scans are read-only; files are never executed
    - Clamd stream scanning avoids writing temp copies of untrusted files
    - Timeouts prevent scanner resource exhaustion
    - Detection results are recorded verbatim for evidence chains
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend_python.logger import logger

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CLAMD_SOCKET_CANDIDATES = [
    "/var/run/clamav/clamd.ctl",
    "/run/clamav/clamd.ctl",
    "/tmp/clamd.socket",
    "C:\\Program Files\\ClamAV\\clamd.socket",
    r"\\.\pipe\clamd",
]

CLAMD_TIMEOUT_SECONDS = 30
CLAMSCAN_TIMEOUT_SECONDS = 60
MAX_SCAN_SIZE_BYTES = 64 * 1024 * 1024


@dataclass
class ClamavDetection:
    """A single ClamAV detection record."""
    signature: str
    file_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the detection to a JSON-safe dict."""
        return asdict(self)


@dataclass
class ClamavScanResult:
    """Aggregate result of a ClamAV scan."""
    file_path: str
    clean: bool = True
    detections: List[ClamavDetection] = field(default_factory=list)
    engine: str = "clamav"
    engine_available: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the scan result to a JSON-safe dict."""
        return {
            "file_path": self.file_path,
            "clean": self.clean,
            "detections": [det.to_dict() for det in self.detections],
            "engine": self.engine,
            "engine_available": self.engine_available,
            "error": self.error,
        }


class ClamavScanner:
    """Runs ClamAV scans through clamd daemon or the clamscan CLI."""

    def __init__(self) -> None:
        self._clamd_available = self._detect_clamd()
        self._clamscan_available = self._detect_clamscan()
        if not self._clamd_available and not self._clamscan_available:
            logger.warn("CLAMAV_SCANNER", "ClamAV not detected; scanning will be skipped")

    @staticmethod
    def _detect_clamd() -> bool:
        """Detect an available clamd daemon socket."""
        if os.name == "nt":
            return False
        for candidate in CLAMD_SOCKET_CANDIDATES:
            if os.path.exists(candidate):
                try:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(2)
                    sock.connect(candidate)
                    sock.close()
                    return True
                except OSError:
                    continue
        return False

    @staticmethod
    def _detect_clamscan() -> bool:
        """Detect the clamscan CLI binary on PATH."""
        return shutil.which("clamscan") is not None

    def _scan_via_clamd(self, file_path: Path) -> ClamavScanResult:
        """Stream the file to clamd for signature scanning."""
        result = ClamavScanResult(file_path=str(file_path), engine="clamd")

        for socket_path in CLAMD_SOCKET_CANDIDATES:
            if os.name == "nt":
                # Windows has no AF_UNIX sockets; clamd on Windows uses named pipes.
                continue
            if not os.path.exists(socket_path):
                continue
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(CLAMD_TIMEOUT_SECONDS)
                sock.connect(socket_path)
                # INSTREAM command
                sock.sendall(b"zINSTREAM\x00")

                with open(file_path, "rb") as fh:
                    while True:
                        chunk = fh.read(4096)
                        if not chunk:
                            sock.sendall(b"\x00\x00\x00\x00")
                            break
                        size = len(chunk).to_bytes(4, "big")
                        sock.sendall(size + chunk)

                response = sock.recv(4096)
                sock.close()

                text = response.decode("utf-8", errors="replace").strip()
                if text and text.lower().startswith("stream: ") and "ok" not in text.lower():
                    signature = text.split(":", 1)[1].strip()
                    result.clean = False
                    result.detections.append(ClamavDetection(signature=signature))
                result.engine_available = True
                return result
            except OSError as exc:
                logger.warn("CLAMAV_SCANNER", f"clamd socket {socket_path} failed: {exc}")

        result.error = "clamd unavailable"
        return result

    def _scan_via_clamscan(self, file_path: Path) -> ClamavScanResult:
        """Run clamscan CLI against the target file."""
        result = ClamavScanResult(file_path=str(file_path), engine="clamscan")
        try:
            proc = subprocess.run(
                ["clamscan", "--no-summary", "--stdout", str(file_path)],
                capture_output=True,
                text=True,
                timeout=CLAMSCAN_TIMEOUT_SECONDS,
            )
            output = proc.stdout + proc.stderr
            for line in output.splitlines():
                if "FOUND" in line:
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        signature = parts[1].replace("FOUND", "").strip()
                        result.detections.append(ClamavDetection(signature=signature, file_path=parts[0].strip()))
                        result.clean = False
            result.engine_available = True
            return result
        except FileNotFoundError:
            result.error = "clamscan binary not found"
        except subprocess.TimeoutExpired:
            result.error = "clamscan timed out"
        except Exception as exc:
            result.error = str(exc)
            logger.error("CLAMAV_SCANNER", f"clamscan failed: {exc}")
        return result

    def scan_file(self, file_path: str) -> ClamavScanResult:
        """
        Scan a file for malware signatures using available ClamAV backends.

        Args:
            file_path: Path to the file to scan.

        Returns:
            ClamavScanResult with detection records.
        """
        path = Path(file_path).resolve()
        result = ClamavScanResult(file_path=str(path))

        if not path.is_file():
            result.error = "File not found"
            return result

        if path.stat().st_size > MAX_SCAN_SIZE_BYTES:
            result.error = f"File exceeds scan size limit of {MAX_SCAN_SIZE_BYTES} bytes"
            logger.warn("CLAMAV_SCANNER", result.error)
            return result

        # Prefer clamd daemon, fall back to clamscan
        if self._clamd_available:
            result = self._scan_via_clamd(path)
            if result.engine_available and not result.error:
                logger.info("CLAMAV_SCANNER", f"clamd scan complete for {path.name}")
                return result

        if self._clamscan_available:
            result = self._scan_via_clamscan(path)
            if result.engine_available:
                logger.info("CLAMAV_SCANNER", f"clamscan complete for {path.name}")
                return result

        result.error = "No ClamAV backend available"
        logger.warn("CLAMAV_SCANNER", f"ClamAV scan skipped for {path.name}: {result.error}")
        return result


# Module-level singleton for reuse across the download pipeline.
clamav_scanner = ClamavScanner()

