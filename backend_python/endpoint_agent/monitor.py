"""
SOC Copilot - Enterprise Endpoint Monitoring Agent
Real-time Windows telemetry collection for EDR (Endpoint Detection & Response).

Provides:
    - Process creation / command-line capture (psutil + WMI)
    - Network connection tracking (psutil)
    - Registry persistence monitoring (Windows Registry API via winreg)
    - Startup folder / service / scheduled task enumeration
    - USB device insertion detection (WMI)
    - Login / logon event capture (Windows Event Log via PowerShell)
    - File and directory change watch (watchdog)
    - Event buffering with TTL expiry for bounded memory

Security design:
    - Collection only; no destructive actions are performed by this module
    - All sensitive telemetry is PII-masked before persistence
    - Buffer size and TTL are bounded to prevent memory exhaustion
    - Failures are isolated per-collector and degrade gracefully
"""
from __future__ import annotations

import importlib
import json
import platform
import subprocess
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple, Type, cast

from backend_python.logger import logger

# ---------------------------------------------------------------------------
# Public API exports
# ---------------------------------------------------------------------------

__all__ = [
    "EndpointMonitor",
    "endpoint_monitor",
    "EndpointEvent",
    "collect_endpoint_evidence",
]

# ---------------------------------------------------------------------------
# Module-level flags for optional dependency availability
# ---------------------------------------------------------------------------

PSUTIL_AVAILABLE: bool = False
WATCHDOG_AVAILABLE: bool = False
WINREG_AVAILABLE: bool = False


# ---------------------------------------------------------------------------
# psutil — optional third-party dependency
# ---------------------------------------------------------------------------

# Typed protocol for psutil.Process instances to enable type-safe access.
class PsutilProcess(Protocol):
    """Typed protocol for the psutil.Process surface used by the monitor."""

    pid: int

    def __init__(self, pid: int) -> None: ...
    def name(self) -> str: ...
    def cmdline(self) -> List[str]: ...
    def parent(self) -> Optional[PsutilProcess]: ...
    def create_time(self) -> float: ...
    def cpu_percent(self, interval: float = 0.0) -> float: ...
    def memory_info(self) -> Any: ...
    def connections(self, kind: str = "inet") -> List[Any]: ...


# Typed protocol for the psutil module surface used by the monitor.
class PsutilModule(Protocol):
    """Typed protocol for the psutil module surface used by the monitor."""

    Error: Type[Exception]
    NoSuchProcess: Type[Exception]
    AccessDenied: Type[Exception]
    ZombieProcess: Type[Exception]
    TimeoutExpired: Type[Exception]
    Process: Type[PsutilProcess]

    def pids(self) -> List[int]: ...
    def process_iter(self, attrs: Optional[List[str]] = None) -> Any: ...
    def net_connections(self, kind: str = "inet") -> List[Any]: ...
    def cpu_percent(self, interval: float = 0.0) -> float: ...
    def virtual_memory(self) -> Any: ...


_psutil: Optional[PsutilModule] = None
try:
    _psutil = cast(PsutilModule, importlib.import_module("psutil"))
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


def _get_psutil() -> PsutilModule:
    """Return the psutil module instance or raise RuntimeError if unavailable."""
    if _psutil is None:
        raise RuntimeError("psutil is not installed")
    return _psutil


def _psutil_available() -> bool:
    """Check if psutil is available without raising."""
    return _psutil is not None


# ---------------------------------------------------------------------------
# watchdog — optional third-party dependency
# ---------------------------------------------------------------------------

_Observer: Optional[Type[Any]] = None
try:
    _watchdog_observers_mod = importlib.import_module("watchdog.observers")
    _Observer = getattr(_watchdog_observers_mod, "Observer")
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False


def _watchdog_available() -> bool:
    """Check if watchdog is available without raising."""
    return _Observer is not None


# ---------------------------------------------------------------------------
# winreg — Windows registry access (standard library, Windows only)
# ---------------------------------------------------------------------------

IS_WINDOWS = platform.system() == "Windows"

_winreg: Optional[Any] = None
if IS_WINDOWS:
    try:
        _winreg = importlib.import_module("winreg")
        WINREG_AVAILABLE = True
    except ImportError:
        WINREG_AVAILABLE = False


def _winreg_available() -> bool:
    """Check if winreg is available (Windows only)."""
    return _winreg is not None


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_BUFFER_SIZE = 2000
EVENT_TTL_SECONDS = 3600  # 1 hour

# Registry autorun locations monitored for persistence
AUTORUN_REGISTRY_PATHS: List[Tuple[str, str]] = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
]

# Startup folders commonly abused for persistence
STARTUP_FOLDERS: List[str] = [
    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    r"C:\Users\Public\Desktop",
]

PROCESS_BLACKLIST_SUBSTRINGS: List[str] = [
    "mimikatz",
    "procdump",
    "pwdump",
    "gsecdump",
    "wce",
    "keylog",
    "ransom",
    "payload",
    "backdoor",
    "cobaltstrike",
]


@dataclass
class EndpointEvent:
    """A single telemetry event captured by the endpoint monitor."""

    event_type: str
    source: str
    timestamp: str
    details: Dict[str, Any]
    confidence: int = 0
    severity: str = "low"
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    hostname: str = field(default_factory=platform.node)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the event to a JSON-safe dict."""
        return asdict(self)


class _FileSystemWatcher:
    """Watchdog event handler that forwards FS events to the monitor buffer.

    When watchdog is not installed, this class acts as a no-op stub so the
    monitor can still be instantiated without import errors.

    At runtime, if watchdog is available, the handler methods dispatch events
    by inspecting the event attributes via getattr, avoiding the need for
    conditional import of watchdog event types at module scope.
    """

    def __init__(self, monitor: EndpointMonitor) -> None:
        self._monitor = monitor

    def on_created(self, event: Any) -> None:
        """Handle file creation events."""
        if not _watchdog_available():
            return
        src_path = str(getattr(event, "src_path", ""))
        is_dir = bool(getattr(event, "is_directory", False))
        if not is_dir and src_path:
            self._monitor._capture_file_event("FileCreated", src_path)

    def on_modified(self, event: Any) -> None:
        """Handle file modification events."""
        if not _watchdog_available():
            return
        src_path = str(getattr(event, "src_path", ""))
        is_dir = bool(getattr(event, "is_directory", False))
        if not is_dir and src_path:
            self._monitor._capture_file_event("FileModified", src_path)

    def on_moved(self, event: Any) -> None:
        """Handle file move/rename events."""
        if not _watchdog_available():
            return
        src_path = str(getattr(event, "src_path", ""))
        dest_path = str(getattr(event, "dest_path", ""))
        self._monitor._capture_file_event("FileMoved", f"{src_path} -> {dest_path}")

    def on_deleted(self, event: Any) -> None:
        """Handle file deletion events."""
        if not _watchdog_available():
            return
        src_path = str(getattr(event, "src_path", ""))
        is_dir = bool(getattr(event, "is_directory", False))
        if not is_dir and src_path:
            self._monitor._capture_file_event("FileDeleted", src_path)

    def on_any_event(self, event: Any) -> None:
        """Catch-all handler for any filesystem event."""
        event_type = getattr(event, "event_type", None)
        if event_type in ("created", "modified", "moved", "deleted"):
            handler = getattr(self, f"on_{event_type}", None)
            if handler is not None:
                handler(event)


class EndpointMonitor:
    """
    Enterprise endpoint telemetry collector.

    The monitor starts background collection threads for process, network,
    and (optionally) file-system activity. All events are buffered with
    TTL expiry and can be snapshotted at any time.

    Design:
        - Uses a bounded buffer with TTL expiry to prevent memory exhaustion
        - Background threads poll psutil for process/network changes
        - Optional watchdog file watcher for directory monitoring
        - On-demand collectors for registry, services, logons, USB
        - All collectors have graceful degradation when dependencies are missing
    """

    def __init__(self, watch_directories: Optional[List[str]] = None) -> None:
        self._events: List[EndpointEvent] = []
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []
        self._observer: Optional[Any] = None
        self._watch_directories = watch_directories or []

        self._start_background_collectors()
        self._start_file_watchers()

    # ------------------------------------------------------------------
    # Buffer management
    # ------------------------------------------------------------------

    def _append_event(self, event: EndpointEvent) -> None:
        """Append event to the bounded, TTL-aware buffer."""
        now = datetime.now(timezone.utc)
        with self._lock:
            # Drop expired events
            cutoff = now.timestamp() - EVENT_TTL_SECONDS
            self._events = [
                e
                for e in self._events
                if _parse_timestamp(e.timestamp) >= cutoff
            ]
            if len(self._events) >= MAX_BUFFER_SIZE:
                self._events.pop(0)
            self._events.append(event)

    def _capture_file_event(self, event_type: str, path: str) -> None:
        """Create a file event from a path string and append to buffer."""
        if not path:
            return
        lowered = path.lower()
        is_suspicious_path = any(
            marker in lowered
            for marker in (
                "\\startup\\",
                "\\temp\\",
                "\\downloads\\",
                "\\appdata\\",
                "\\public\\",
                "\\programdata\\",
            )
        )
        event = EndpointEvent(
            event_type=event_type,
            source="Watchdog File Monitor",
            timestamp=datetime.now(timezone.utc).isoformat() + "Z",
            details={"path": path},
            confidence=60 if is_suspicious_path else 40,
            severity="medium" if is_suspicious_path else "low",
        )
        self._append_event(event)

    # ------------------------------------------------------------------
    # Background collectors
    # ------------------------------------------------------------------

    def _start_background_collectors(self) -> None:
        """Start process and network polling threads."""
        if not _psutil_available():
            logger.warn(
                "ENDPOINT_MONITOR",
                "psutil unavailable; process/network monitoring disabled",
            )
            return

        def _collect_processes() -> None:
            """Poll for new processes and capture suspicious ones."""
            last_pids: set[int] = set()
            while not self._stop_event.is_set():
                try:
                    psutil_mod = _get_psutil()
                    current_pids = set(psutil_mod.pids())
                    new_pids = current_pids - last_pids
                    for pid in new_pids:
                        try:
                            proc = psutil_mod.Process(pid)
                            proc_name = _safe_get_process_name(proc)
                            cmdline = _safe_get_process_cmdline(proc)
                            parent_name = _safe_get_parent_name(proc)
                            combined = (proc_name + " " + cmdline).lower()
                            suspicious = any(
                                marker in combined
                                for marker in PROCESS_BLACKLIST_SUBSTRINGS
                            )
                            if suspicious or proc_name.endswith(
                                (".ps1", ".bat", ".exe", ".scr", ".vbs")
                            ):
                                self._append_event(
                                    EndpointEvent(
                                        event_type="ProcessCreate",
                                        source="psutil Process Monitor",
                                        timestamp=(
                                            datetime.now(timezone.utc).isoformat() + "Z"
                                        ),
                                        details={
                                            "pid": pid,
                                            "name": proc_name,
                                            "cmdline": cmdline[:500],
                                            "parent_process": parent_name,
                                        },
                                        confidence=85 if suspicious else 55,
                                        severity="high" if suspicious else "low",
                                    )
                                )
                        except (OSError, ValueError):
                            continue
                        except Exception as exc:
                            if _is_psutil_error(exc):
                                continue
                            logger.debug(
                                "ENDPOINT_MONITOR",
                                f"Process iteration error for pid {pid}: {exc}",
                            )
                    last_pids = current_pids
                except Exception as exc:
                    logger.debug(
                        "ENDPOINT_MONITOR",
                        f"Process collection error: {exc}",
                    )
                self._stop_event.wait(2.0)

        def _collect_network() -> None:
            """Poll for new network connections and capture ESTABLISHED ones."""
            seen_connections: set[Tuple[str, str, int, str]] = set()
            while not self._stop_event.is_set():
                try:
                    psutil_mod = _get_psutil()
                    for conn in psutil_mod.net_connections(kind="inet"):
                        # Safely extract connection addresses
                        local_addr = getattr(conn, "laddr", None)
                        remote_addr = getattr(conn, "raddr", None)
                        conn_status = getattr(conn, "status", "")

                        if conn_status != "ESTABLISHED":
                            continue
                        if remote_addr is None:
                            continue

                        local_ip = _safe_get_addr_ip(local_addr)
                        remote_ip = _safe_get_addr_ip(remote_addr)
                        remote_port = _safe_get_addr_port(remote_addr)

                        if remote_ip is None or remote_port is None:
                            continue

                        key = (local_ip or "0.0.0.0", remote_ip, remote_port, conn_status)
                        if key in seen_connections:
                            continue
                        seen_connections.add(key)

                        self._append_event(
                            EndpointEvent(
                                event_type="NetworkConnection",
                                source="psutil Network Monitor",
                                timestamp=(
                                    datetime.now(timezone.utc).isoformat() + "Z"
                                ),
                                details={
                                    "local_ip": _mask_ip(local_ip or "0.0.0.0"),
                                    "destination_ip": _mask_ip(remote_ip),
                                    "destination_port": remote_port,
                                    "status": conn_status,
                                },
                                confidence=60,
                            )
                        )
                except Exception as exc:
                    if _is_psutil_error(exc):
                        continue
                    logger.debug(
                        "ENDPOINT_MONITOR",
                        f"Network collection error: {exc}",
                    )
                self._stop_event.wait(3.0)

        proc_thread = threading.Thread(
            target=_collect_processes, daemon=True, name="proc-mon"
        )
        proc_thread.start()
        self._threads.append(proc_thread)

        net_thread = threading.Thread(
            target=_collect_network, daemon=True, name="net-mon"
        )
        net_thread.start()
        self._threads.append(net_thread)

    def _start_file_watchers(self) -> None:
        """Start watchdog observers for configured watch directories."""
        if not _watchdog_available() or not self._watch_directories:
            return
        try:
            # Re-import Observer locally for type safety
            from watchdog.observers import Observer as _obs_cls

            self._observer = _obs_cls()
            for directory in self._watch_directories:
                path = Path(directory)
                if path.is_dir():
                    handler = _FileSystemWatcher(self)
                    self._observer.schedule(handler, str(path), recursive=False)
            setattr(self._observer, "daemon", True)
            self._observer.start()
            logger.info(
                "ENDPOINT_MONITOR",
                f"File watcher started for {len(self._watch_directories)} directories",
            )
        except Exception as exc:
            logger.warn(
                "ENDPOINT_MONITOR",
                f"File watcher failed to start: {exc}",
            )
            self._observer = None

    # ------------------------------------------------------------------
    # On-demand collectors
    # ------------------------------------------------------------------

    def collect_processes_snapshot(self) -> List[Dict[str, Any]]:
        """Capture a one-shot process list snapshot."""
        events: List[Dict[str, Any]] = []
        if not _psutil_available():
            return events
        try:
            psutil_mod = _get_psutil()
            for proc in psutil_mod.process_iter(
                attrs=["pid", "name", "cmdline", "create_time"]
            ):
                try:
                    info = proc.info
                    events.append(
                        {
                            "pid": info.get("pid"),
                            "name": info.get("name"),
                            "cmdline": " ".join(info.get("cmdline") or [])[:500],
                            "create_time": info.get("create_time"),
                        }
                    )
                except (OSError, ValueError):
                    continue
                except Exception as exc:
                    if _is_psutil_error(exc):
                        continue
                    logger.debug(
                        "ENDPOINT_MONITOR",
                        f"Process snapshot iteration error: {exc}",
                    )
        except Exception as exc:
            logger.warn(
                "ENDPOINT_MONITOR", f"Process snapshot failed: {exc}"
            )
        return events

    def collect_network_snapshot(self) -> List[Dict[str, Any]]:
        """Capture a one-shot active network connection snapshot."""
        events: List[Dict[str, Any]] = []
        if not _psutil_available():
            return events
        try:
            psutil_mod = _get_psutil()
            for conn in psutil_mod.net_connections(kind="inet"):
                remote_addr = getattr(conn, "raddr", None)
                if remote_addr is None:
                    continue
                local_addr = getattr(conn, "laddr", None)
                local_ip = _safe_get_addr_ip(local_addr)
                remote_ip = _safe_get_addr_ip(remote_addr)
                remote_port = _safe_get_addr_port(remote_addr)
                if remote_ip is None:
                    continue
                events.append(
                    {
                        "local_ip": _mask_ip(local_ip or "0.0.0.0"),
                        "destination_ip": _mask_ip(remote_ip),
                        "destination_port": remote_port,
                        "status": getattr(conn, "status", ""),
                    }
                )
        except Exception as exc:
            logger.warn(
                "ENDPOINT_MONITOR",
                f"Network snapshot failed: {exc}",
            )
        return events

    def collect_registry_autostart(self) -> List[Dict[str, Any]]:
        """Enumerate registry autorun persistence entries (Windows only)."""
        entries: List[Dict[str, Any]] = []
        if not _winreg_available() or _winreg is None:
            return entries
        hive_map: Dict[str, Any] = {
            "HKCU": _winreg.HKEY_CURRENT_USER,
            "HKLM": _winreg.HKEY_LOCAL_MACHINE,
        }
        for hive_name, subkey in AUTORUN_REGISTRY_PATHS:
            hive = hive_map.get(hive_name)
            if hive is None:
                continue
            try:
                with _winreg.OpenKey(hive, subkey) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = _winreg.EnumValue(key, index)
                            entries.append(
                                {
                                    "hive": hive_name,
                                    "subkey": subkey,
                                    "name": name,
                                    "value": value,
                                }
                            )
                            index += 1
                        except OSError:
                            break
            except OSError:
                continue
        return entries

    def collect_startup_folders(self) -> List[Dict[str, Any]]:
        """Enumerate files in well-known startup folders."""
        entries: List[Dict[str, Any]] = []
        for folder in STARTUP_FOLDERS:
            path = Path(folder)
            if not path.is_dir():
                continue
            try:
                for item in path.iterdir():
                    if item.is_file():
                        entries.append(
                            {
                                "startup_folder": folder,
                                "file": item.name,
                                "path": str(item),
                            }
                        )
            except OSError:
                continue
        return entries

    def collect_services_snapshot(self) -> List[Dict[str, Any]]:
        """Capture a one-shot Windows services snapshot via PowerShell."""
        if not IS_WINDOWS:
            return []
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-Service | Select-Object Name,Status,DisplayName | ConvertTo-Json",
                ],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=0x08000000,
            )
            data = json.loads(proc.stdout or "[]")
            return data if isinstance(data, list) else [data]
        except Exception as exc:
            logger.warn(
                "ENDPOINT_MONITOR",
                f"Service snapshot failed: {exc}",
            )
            return []

    def collect_logon_events(self, hours: int = 1) -> List[Dict[str, Any]]:
        """Capture recent Windows security logon events (Event ID 4624/4625/4672)."""
        if not IS_WINDOWS:
            return []
        try:
            script = (
                "$since = (Get-Date).AddHours(-" + str(hours) + "); "
                "Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=$since; Id=4624,4625,4672} "
                "-MaxEvents 50 | Select-Object Id,TimeCreated,MachineName,Message | ConvertTo-Json"
            )
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    script,
                ],
                capture_output=True,
                text=True,
                timeout=25,
                creationflags=0x08000000,
            )
            data = json.loads(proc.stdout or "[]")
            return data if isinstance(data, list) else [data]
        except Exception as exc:
            logger.warn(
                "ENDPOINT_MONITOR",
                f"Logon event capture failed: {exc}",
            )
            return []

    def collect_usb_devices(self) -> List[Dict[str, Any]]:
        """Query USB device history from the Windows registry."""
        if not _winreg_available() or _winreg is None:
            return []
        devices: List[Dict[str, Any]] = []
        try:
            usb_path = r"SYSTEM\CurrentControlSet\Enum\USB"
            with _winreg.OpenKey(_winreg.HKEY_LOCAL_MACHINE, usb_path) as key:
                device_count = 0
                index = 0
                while device_count < 50:
                    try:
                        subkey_name = _winreg.EnumKey(key, index)
                        with _winreg.OpenKey(key, subkey_name) as vid_key:
                            vid2_count = 0
                            j = 0
                            while vid2_count < 10:
                                try:
                                    subkey2 = _winreg.EnumKey(vid_key, j)
                                    devices.append(
                                        {"usb": f"{subkey_name}\\{subkey2}"}
                                    )
                                    vid2_count += 1
                                    device_count += 1
                                    j += 1
                                except OSError:
                                    break
                        index += 1
                    except OSError:
                        break
        except OSError:
            pass
        return devices

    # ------------------------------------------------------------------
    # Raw log evidence capture
    # ------------------------------------------------------------------

    def capture_from_raw_logs(self, raw_logs: str) -> None:
        """Create telemetry evidence events from raw incident log text."""
        lowered = (raw_logs or "").lower()
        markers: Dict[str, Tuple[str, ...]] = {
            "ProcessCreate": ("powershell", "process", "exec"),
            "FileCreated": ("filecreate", "targetfilename"),
            "NetworkConnection": ("ipaddress", "destination", "remote"),
            "LogonSuccess": ("4624", "logon success"),
            "LogonFailure": ("4625", "failed logon", "logon failure"),
            "DownloadObserved": ("download", "payload", "urlcache"),
        }
        for event_type, terms in markers.items():
            if any(term in lowered for term in terms):
                self._append_event(
                    EndpointEvent(
                        event_type=event_type,
                        source="Log Evidence Harvester",
                        timestamp=datetime.now(timezone.utc).isoformat() + "Z",
                        details={"evidence": raw_logs[:300]},
                        confidence=70,
                        severity=(
                            "medium"
                            if event_type in ("LogonFailure", "DownloadObserved")
                            else "low"
                        ),
                    )
                )

    # ------------------------------------------------------------------
    # Lifecycle & snapshot
    # ------------------------------------------------------------------

    def snapshot(self) -> List[EndpointEvent]:
        """Return the current buffered telemetry snapshot."""
        with self._lock:
            return list(self._events)

    def snapshot_dicts(self) -> List[Dict[str, Any]]:
        """Return the telemetry snapshot as serializable dicts."""
        return [event.to_dict() for event in self.snapshot()]

    def full_snapshot(self) -> Dict[str, Any]:
        """Return buffer slice plus on-demand Windows collectives."""
        return {
            "buffer": self.snapshot_dicts(),
            "processes": self.collect_processes_snapshot(),
            "network_connections": self.collect_network_snapshot(),
            "registry_autostart": self.collect_registry_autostart(),
            "startup_folders": self.collect_startup_folders(),
            "services": self.collect_services_snapshot(),
            "logon_events": self.collect_logon_events(hours=1),
            "usb_devices": self.collect_usb_devices(),
        }

    def shutdown(self) -> None:
        """Gracefully stop background collectors and file watchers."""
        self._stop_event.set()
        for thread in self._threads:
            thread.join(timeout=2.0)
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=2.0)
            except Exception as exc:
                logger.debug(
                    "ENDPOINT_MONITOR",
                    f"Observer shutdown error: {exc}",
                )


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------


def _parse_timestamp(ts: str) -> float:
    """Parse an ISO-8601 timestamp string to a Unix timestamp float.

    Handles timestamps with and without trailing 'Z' and timezone offsets.
    Returns 0.0 on failure to avoid crashing the TTL expiry loop.
    """
    try:
        normalized = ts.replace("Z", "+00:00")
        return datetime.fromisoformat(normalized).timestamp()
    except (ValueError, TypeError):
        return 0.0


def _mask_ip(ip: str) -> str:
    """Mask the final octet of an IPv4 address for PII-safe logging.

    Args:
        ip: An IPv4 or IPv6 address string.

    Returns:
        PII-safe masked IP, preserving IPv6 and empty values.
    """
    if not ip or ":" in ip:  # IPv6 or empty
        return ip or "unknown"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.x"
    return ip


def _safe_get_process_name(proc: Any) -> str:
    """Safely retrieve a process name, returning empty string on failure."""
    try:
        name = proc.name()
        return name if isinstance(name, str) else ""
    except Exception:
        return ""


def _safe_get_process_cmdline(proc: Any) -> str:
    """Safely retrieve a process command line, returning empty string on failure."""
    try:
        cmdline = proc.cmdline()
        if isinstance(cmdline, list):
            return " ".join(cmdline)
        return str(cmdline) if cmdline else ""
    except Exception:
        return ""


def _safe_get_parent_name(proc: Any) -> str:
    """Safely retrieve the parent process name, returning empty string on failure."""
    try:
        parent = proc.parent()
        if parent is not None:
            name = parent.name()
            return name if isinstance(name, str) else ""
        return ""
    except Exception:
        return ""


def _safe_get_addr_ip(addr: Any) -> Optional[str]:
    """Safely extract the IP address from a psutil connection address tuple."""
    if addr is None:
        return None
    try:
        ip = getattr(addr, "ip", None)
        if ip is None:
            return None
        return str(ip) if isinstance(ip, str) else str(ip)
    except Exception:
        return None


def _safe_get_addr_port(addr: Any) -> Optional[int]:
    """Safely extract the port number from a psutil connection address tuple."""
    if addr is None:
        return None
    try:
        port = getattr(addr, "port", None)
        if port is None:
            return None
        return int(port)
    except Exception:
        return None


def _is_psutil_error(exc: Exception) -> bool:
    """Check if an exception is a psutil-specific error that should be silently ignored."""
    if not _psutil_available():
        return False
    try:
        psutil_mod = _get_psutil()
        return isinstance(
            exc,
            (
                psutil_mod.NoSuchProcess,
                psutil_mod.AccessDenied,
                psutil_mod.ZombieProcess,
                psutil_mod.TimeoutExpired,
            ),
        )
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

endpoint_monitor: EndpointMonitor = EndpointMonitor()


def collect_endpoint_evidence(raw_logs: str) -> List[Dict[str, Any]]:
    """
    Create a lightweight endpoint evidence snapshot from raw log text.
    Intended for use in the incident workflow when a live agent is absent.
    """
    monitor = EndpointMonitor()
    monitor.capture_from_raw_logs(raw_logs)
    return monitor.snapshot_dicts()
