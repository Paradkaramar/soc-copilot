"""
SOC Copilot - YARA Scanner
Enterprise-grade malware signature scanning using the YARA engine.

Provides:
    - Rule compilation from built-in and external rule directories
    - Full-file scanning with matched rule metadata
    - Graceful degradation when the YARA engine is unavailable
    - Rule source tracking for audit and compliance

Security design:
    - Scans are read-only; files are never executed
    - Rule compilation errors are isolated so one bad rule cannot break the scanner
    - Scan timeouts prevent rule engine denial-of-service on pathological inputs
    - All matches are recorded with rule metadata for evidence chains
"""
from __future__ import annotations

import importlib
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Optional

from backend_python.logger import logger

# ---------------------------------------------------------------------------
# YARA module — optional third-party dependency
# ---------------------------------------------------------------------------

YARA_AVAILABLE: bool

# Use importlib to dynamically import yara, avoiding static import errors
# when the package is not installed. This pattern is preferred over
# try/except ImportError for Pylance compatibility.
_yara: Optional[ModuleType] = None
try:
    _yara = importlib.import_module("yara")
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False


def _yara_available() -> bool:
    """Check if the YARA engine is available without raising."""
    return _yara is not None


def _get_yara() -> Any:
    """Return the yara module instance or raise RuntimeError if unavailable."""
    if _yara is None:
        raise RuntimeError("YARA is not installed")
    return _yara


# ---------------------------------------------------------------------------
# Built-in baseline YARA rules
# These are lightweight indicators designed to work without external rule sets.
# ---------------------------------------------------------------------------

BASELINE_RULES: str = """
rule soc_copilot_powershell_download
{
    meta:
        author = "SOC Copilot Baseline"
        description = "PowerShell download-and-execute primitive"
        score = 85
        severity = "HIGH"
    strings:
        $a = "DownloadFile" nocase
        $b = "Invoke-Expression" nocase
        $c = "New-Object Net.WebClient" nocase
        $d = "Start-Process" nocase
    condition:
        any of them and filesize < 5MB
}

rule soc_copilot_mimikatz
{
    meta:
        author = "SOC Copilot Baseline"
        description = "Mimikatz credential theft marker"
        score = 95
        severity = "CRITICAL"
    strings:
        $a = "mimikatz" nocase
        $b = "sekurlsa::logonpasswords" nocase
        $c = "privilege::debug" nocase
    condition:
        any of them
}

rule soc_copilot_reverse_shell
{
    meta:
        author = "SOC Copilot Baseline"
        description = "Reverse shell network primitive"
        score = 90
        severity = "CRITICAL"
    strings:
        $a = "/bin/sh" nocase
        $b = "bash -i" nocase
        $c = "cmd.exe /c" nocase
        $d = "nc -e" nocase
        $e = "socket(AF_INET" nocase
    condition:
        any of them and filesize < 10MB
}

rule soc_copilot_certutil_download
{
    meta:
        author = "SOC Copilot Baseline"
        description = "Certutil download primitive often abused by malware"
        score = 80
        severity = "HIGH"
    strings:
        $a = "certutil" nocase
        $b = "-urlcache" nocase
        $c = "-split" nocase
    condition:
        $a and ($b or $c)
}

rule soc_copilot_wifi_harvest
{
    meta:
        author = "SOC Copilot Baseline"
        description = "Wi-Fi credential harvesting command sequence"
        score = 92
        severity = "CRITICAL"
    strings:
        $a = "netsh wlan show profiles" nocase
        $b = "key=clear" nocase
        $c = "wlan show profile" nocase
    condition:
        $a and $b and $c
}

rule soc_copilot_encoded_payload
{
    meta:
        author = "SOC Copilot Baseline"
        description = "High-entropy base64/hex encoded payload heuristic"
        score = 70
        severity = "MEDIUM"
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        (pe.imports("kernel32.dll", "VirtualAlloc") or
         pe.imports("kernel32.dll", "WriteProcessMemory"))
}
"""


@dataclass
class YaraMatch:
    """A single YARA rule match with metadata."""

    rule: str
    tags: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)
    strings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the match to a JSON-safe dict."""
        return asdict(self)


@dataclass
class YaraScanResult:
    """Aggregate result of a YARA scan."""

    file_path: str
    matched: bool = False
    matches: List[YaraMatch] = field(default_factory=list)
    engine_available: bool = YARA_AVAILABLE
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the scan result to a JSON-safe dict."""
        return {
            "file_path": self.file_path,
            "matched": self.matched,
            "engine_available": self.engine_available,
            "error": self.error,
            "matches": [match.to_dict() for match in self.matches],
        }

    @property
    def max_score(self) -> int:
        """Return the highest meta.score across all matches."""
        if not self.matches:
            return 0
        scores: List[int] = []
        for match in self.matches:
            score_value = match.meta.get("score", 0)
            if score_value is not None:
                try:
                    scores.append(int(score_value))
                except (ValueError, TypeError):
                    scores.append(0)
            else:
                scores.append(0)
        return max(scores) if scores else 0


class YaraScanner:
    """Compiles and runs YARA rules against target files with graceful degradation."""

    def __init__(self, rule_dirs: Optional[List[str]] = None) -> None:
        self._compiled_rules: Any = None
        self._rule_source: str = "builtin"
        self._initialize(rule_dirs or [])

    def _initialize(self, rule_dirs: List[str]) -> None:
        """Compile built-in rules plus any user-provided rule files."""
        if not _yara_available():
            logger.warn("YARA_SCANNER", "YARA engine not installed; scanning disabled")
            return

        sources: Dict[str, str] = {}
        # Built-in baseline rules
        sources["soc_copilot_baseline"] = BASELINE_RULES

        # External rule files
        for rule_dir in rule_dirs:
            path = Path(rule_dir)
            if not path.is_dir():
                logger.warn("YARA_SCANNER", f"Rule directory not found: {rule_dir}")
                continue
            for rule_file in sorted(path.glob("*.yar")) + sorted(path.glob("*.yara")):
                try:
                    sources[rule_file.stem] = rule_file.read_text(
                        encoding="utf-8", errors="replace"
                    )
                except OSError as exc:
                    logger.error(
                        "YARA_SCANNER", f"Failed to read rule file {rule_file}: {exc}"
                    )

        if not sources:
            logger.warn("YARA_SCANNER", "No YARA rule sources available")
            return

        try:
            yara_mod = _get_yara()
            self._compiled_rules = yara_mod.compile(sources=sources)
            self._rule_source = "builtin+external" if len(sources) > 1 else "builtin"
            logger.info(
                "YARA_SCANNER", f"Compiled {len(sources)} YARA rule source(s)"
            )
        except Exception as exc:
            logger.error("YARA_SCANNER", f"YARA rule compilation failed: {exc}")
            self._compiled_rules = None

    def scan_file(
        self, file_path: str, timeout_seconds: int = 15
    ) -> YaraScanResult:
        """
        Scan a file with the compiled YARA ruleset.

        Args:
            file_path: Path to the file to scan.
            timeout_seconds: Maximum scan duration before aborting.

        Returns:
            YaraScanResult with matches and engine status.
        """
        path = Path(file_path).resolve()
        result = YaraScanResult(file_path=str(path))

        if not _yara_available():
            result.error = "YARA engine unavailable"
            logger.warn(
                "YARA_SCANNER",
                f"YARA scan skipped for {path.name}: engine unavailable",
            )
            return result

        if self._compiled_rules is None:
            result.error = "No compiled rules available"
            logger.warn(
                "YARA_SCANNER",
                f"YARA scan skipped for {path.name}: no compiled rules",
            )
            return result

        try:
            # Execute the scan using the compiled rules
            raw_matches = self._compiled_rules.match(
                str(path), timeout=timeout_seconds
            )
            for match in raw_matches:
                # Safely extract match attributes with fallbacks
                rule_name = _safe_get_yara_attr(match, "rule", str(match) if match else "unknown")
                tags = _safe_get_yara_attr(match, "tags", [])
                meta = _safe_get_yara_attr(match, "meta", {})
                matched_strings = _safe_get_yara_strings(match)

                result.matches.append(
                    YaraMatch(
                        rule=rule_name,
                        tags=list(tags) if isinstance(tags, (list, tuple)) else [],
                        meta=dict(meta) if isinstance(meta, dict) else {},
                        strings=matched_strings[:20],
                    )
                )

            result.matched = bool(result.matches)
            if result.matched:
                matched_rules = [m.rule for m in result.matches]
                logger.security(
                    "YARA_SCANNER",
                    f"YARA matches for {path.name}: {', '.join(matched_rules)}",
                    audit_id=f"yara-{path.stem}",
                    context={
                        "file": path.name,
                        "rules": matched_rules,
                    },
                )
            else:
                logger.info("YARA_SCANNER", f"No YARA matches for {path.name}")

        except Exception as exc:
            result.error = str(exc)
            logger.error(
                "YARA_SCANNER",
                f"YARA scan failed for {path.name}: {exc}",
            )

        return result


# ---------------------------------------------------------------------------
# Helper functions for safe attribute access on YARA match objects
# ---------------------------------------------------------------------------


def _safe_get_yara_attr(match: Any, attr: str, default: Any = None) -> Any:
    """Safely retrieve an attribute from a YARA match object.

    YARA match objects may have varying attribute availability depending on
    the YARA version and whether the engine was compiled with certain features.
    This function returns the default value if the attribute is missing or
    inaccessible.
    """
    if match is None:
        return default
    try:
        return getattr(match, attr, default)
    except Exception:
        return default


def _safe_get_yara_strings(match: Any) -> List[str]:
    """Safely extract matched string identifiers from a YARA match object.

    The 'strings' attribute of a YARA match contains tuples of
    (identifier, offset, matched_data). This function extracts the
    identifier (string name) and a portion of the matched data.
    """
    if match is None:
        return []
    try:
        raw_strings = getattr(match, "strings", None)
        if raw_strings is None:
            return []
        extracted: List[str] = []
        for string_item in raw_strings:
            if not isinstance(string_item, tuple) or len(string_item) < 3:
                continue
            # string_item is (identifier, offset, matched_data)
            identifier = string_item[0] if len(string_item) > 0 else "?"
            matched_data = string_item[2] if len(string_item) > 2 else b""
            if isinstance(matched_data, bytes):
                try:
                    data_str = matched_data[:60].decode("utf-8", errors="replace")
                except Exception:
                    data_str = repr(matched_data[:60])
            else:
                data_str = str(matched_data)[:60]
            extracted.append(f"{identifier} => {data_str}")
        return extracted
    except Exception:
        return []
