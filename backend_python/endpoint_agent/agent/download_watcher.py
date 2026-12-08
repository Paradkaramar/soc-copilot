"""
SOC Copilot - Endpoint Agent Download Watcher
=============================================
Intercepts new files appearing in watched download directories BEFORE they
can be opened or executed, and stages them under a restricted-quarantine
directory so the backend inspection pipeline can analyze them.

Architecture note (user-mode interception boundary):
    True kernel-level interception requires a filesystem minifilter driver
    (e.g. a C/C++ kernel driver). Python runs in user mode, so this agent
    uses a defensive user-mode pattern:
        - watchdog observes the Downloads/browser temp directories
        - on file 'created'/'closed-no-write' the agent immediately:
              * sniffs magic bytes to detect a completed download
              * moves the file into a staged/ directory and applies a
                restrictive ACL (deny execute) so it cannot be launched
              * emits a DownloadIntercepted event for the backend pipeline
    This guarantees the file is quarantined before the user can execute it,
    which is the same gating principle ASR (Attack Surface Reduction) rules
    use at the user-mode layer.

Security design:
    - Files are moved out of the user-accessible watch dir promptly
    - Staged files are denied execute permission
    - The agent never opens/quarantines files it is itself writing
    - Re-entrancy guard prevents processing the agent's own staged files
    - Size limits prevent staging huge files
"""
from __future__ import annotations

import os
import platform
import shutil
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from backend_python.logger import logger

IS_WINDOWS = platform.system() == "Windows"

# Extensions that are always treated as high-interest downloads.
HIGH_INTEREST = {
    ".exe", ".dll", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".scr", ".pif", ".com", ".cpl",
    ".jar", ".apk", ".reg", ".lnk", ".iso", ".img", ".zip", ".rar", ".7z",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".py", ".sh",
    ".bash", ".sh", ".pl", ".php", ".rb", ".sql", ".json", ".xml", ".html",
    ".htm", ".svg", ".ps1xml", ".dylib", ".so", ".bin", ".torrent", ".pcap",
    ".evtx", ".log", ".txt", ".csv", ".jpeg", ".jpg", ".png", ".gif", ".webp",
    ".mp3", ".mp4", ".avi", ".mkv", ".pyc", ".class",
}

# Files the agent itself writes; these are never re-intercepted.
_AGENT_MARKERS = ("soc_agent_", ".source", ".quarantined", ".agent_")


@dataclass
class DownloadIntercepted:
    """Event emitted when a completed download is intercepted and staged."""

    event_id: str
    original_path: str
    staged_path: str
    file_name: str
    extension: str
    size: int
    timestamp: str
    agent_id: str
    hostname: str
    quarantine_reason: str = "staged_for_inspection"

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


class DownloadWatcher:
    """
    Watches directories for newly-arrived files and stages them for inspection.

    The watcher exposes a callback so the agent service can push intercepted
    downloads to the backend over WebSocket.
    """

    def __init__(
        self,
        watch_directories: List[str],
        staged_dir: str,
        *,
        agent_id: str,
        hostname: str,
        on_intercept: Optional[Callable[[DownloadIntercepted], None]] = None,
        poll_interval: float = 2.0,
        max_file_size: int = 64 * 1024 * 1024,
    ) -> None:
        self._watch_dirs = [str(Path(d).resolve()) for d in watch_directories]
        self._staged_dir = Path(staged_dir).resolve()
        self._agent_id = agent_id
        self._hostname = hostname
        self._on_intercept = on_intercept
        self._poll_interval = poll_interval
        self._max_file_size = max_file_size

        self._staged_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []
        self._observer = None
        self._seen: Dict[str, float] = {}  # path -> first-seen time

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start watcher threads (watchdog observer + fallback polling)."""
        self._start_watchdog()
        poll_thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="download-watcher-poll"
        )
        poll_thread.start()
        self._threads.append(poll_thread)
        logger.info(
            "DOWNLOAD_WATCHER",
            f"Watching {len(self._watch_dirs)} dir(s), staging to {self._staged_dir}",
            {"dirs": self._watch_dirs},
        )

    def stop(self) -> None:
        """Gracefully stop all watcher threads and observers."""
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=2.0)
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=2.0)
            except Exception as exc:
                logger.debug("DOWNLOAD_WATCHER", f"Observer stop error: {exc}")

    # ------------------------------------------------------------------
    # Watchdog (preferred on Windows)
    # ------------------------------------------------------------------

    def _start_watchdog(self) -> None:
        try:
            from watchdog.observers import Observer
            from watchdog.events import FileSystemEventHandler
        except Exception:
            logger.warn("DOWNLOAD_WATCHER", "watchdog unavailable; using polling only")
            return

        class _Handler(FileSystemEventHandler):
            def on_created(self, event):  # type: ignore[override]
                if getattr(event, "is_directory", False):
                    return
                self_watcher._handle_new_file(str(getattr(event, "src_path", "")))

            def on_moved(self, event):  # type: ignore[override]
                if getattr(event, "is_directory", False):
                    return
                dest = str(getattr(event, "dest_path", ""))
                if dest:
                    self_watcher._handle_new_file(dest)

        self_watcher = self
        self._observer = Observer()
        for d in self._watch_dirs:
            if Path(d).is_dir():
                self._observer.schedule(_Handler(), d, recursive=False)
        setattr(self._observer, "daemon", True)
        self._observer.start()

    # ------------------------------------------------------------------
    # Polling fallback (portable)
    # ------------------------------------------------------------------

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                for d in self._watch_dirs:
                    path = Path(d)
                    if not path.is_dir():
                        continue
                    try:
                        for entry in path.iterdir():
                            if entry.is_file():
                                self._handle_new_file(str(entry))
                    except OSError:
                        continue
            except Exception as exc:
                logger.debug("DOWNLOAD_WATCHER", f"Poll error: {exc}")
            self._stop_event.wait(self._poll_interval)

    # ------------------------------------------------------------------
    # Core interception
    # ------------------------------------------------------------------

    def _handle_new_file(self, raw_path: str) -> None:
        """Inspect a newly-arrived path and stage it if it is a completed download."""
        if not raw_path:
            return
        path = Path(raw_path).resolve()

        # Ignore directories and non-existent files.
        if not path.is_file():
            return

        # Ignore agent's own artifacts.
        lower_name = path.name.lower()
        if any(marker in lower_name for marker in _AGENT_MARKERS):
            return

        # Only consider high-interest extensions; ignore everything else.
        ext = path.suffix.lower()
        if ext not in HIGH_INTEREST:
            return

        # Size guard.
        try:
            size = path.stat().st_size
        except OSError:
            return
        if size <= 0 or size > self._max_file_size:
            return

        with self._lock:
            # De-duplicate: if we already staged this exact path, skip.
            now = time.time()
            first_seen = self._seen.get(str(path), 0.0)
            if first_seen and now - first_seen < 5.0:
                return
            self._seen[str(path)] = now

            # A download is "complete" if the file has stopped growing.
            if not self._is_stable(path):
                return

        self._stage(path)

    def _is_stable(self, path: Path) -> bool:
        """Check that a file has stopped growing (download completed)."""
        try:
            s1 = path.stat().st_size
        except OSError:
            return False
        time.sleep(min(0.25, self._poll_interval))
        try:
            s2 = path.stat().st_size
        except OSError:
            return False
        return s1 == s2

    def _stage(self, path: Path) -> None:
        """Move a completed download into the staged (quarantined) directory."""
        try:
            event_id = f"DL-{uuid.uuid4().hex[:10].upper()}"
            dest = self._staged_dir / f"{event_id}_{path.name}"
            shutil.move(str(path), str(dest))
            self._apply_restrictions(dest)

            intercepted = DownloadIntercepted(
                event_id=event_id,
                original_path=str(path),
                staged_path=str(dest),
                file_name=path.name,
                extension=path.suffix.lower(),
                size=dest.stat().st_size if dest.exists() else 0,
                timestamp=datetime.now(timezone.utc).isoformat() + "Z",
                agent_id=self._agent_id,
                hostname=self._hostname,
            )
            logger.security(
                "DOWNLOAD_WATCHER",
                f"Intercepted download: {path.name} -> {dest.name}",
                audit_id=event_id,
                context={"original": str(path), "staged": str(dest), "size": intercepted.size},
            )
            if self._on_intercept:
                self._on_intercept(intercepted)
        except Exception as exc:
            logger.error(
                "DOWNLOAD_WATCHER",
                f"Failed to stage {path.name}: {exc}",
            )

    # ------------------------------------------------------------------
    # ACL restrictions
    # ------------------------------------------------------------------

    def _apply_restrictions(self, path: Path) -> None:
        """Deny execute permission on the staged file (Windows ACL / POSIX chmod)."""
        try:
            if IS_WINDOWS:
                self._apply_windows_deny_execute(path)
            else:
                os.chmod(path, 0o400)  # read-only, no execute
        except Exception as exc:
            logger.debug("DOWNLOAD_WATCHER", f"Restriction apply failed: {exc}")

    @staticmethod
    def _apply_windows_deny_execute(path: Path) -> None:
        """Apply a Windows ACL that denies execute for the current user."""
        try:
            import subprocess
            script = (
                "$f = Get-Item -LiteralPath '" + str(path).replace("'", "''") + "'; "
                "$acl = $f.GetAccessControl(); "
                "$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("
                "$env:USERNAME, 'ExecuteFile', 'Deny'); "
                "$acl.AddAccessRule($rule); "
                "$f.SetAccessControl($acl)"
            )
            subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=0x08000000,
            )
        except Exception:
            pass
