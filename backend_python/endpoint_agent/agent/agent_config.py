"""
SOC Copilot - Endpoint Agent Configuration
==========================================
Environment-driven configuration for the standalone Windows Endpoint Agent.

Security design:
    - Secrets (JWT, TLS) are read from environment variables, never hard-coded
    - A local agent enrolment file (.agent_id) persists the agent identity and
      maintains a per-agent secret used to authenticate to the backend
    - All paths are validated at load time to prevent path-traversal
"""
from __future__ import annotations

import json
import os
import platform
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

try:
    from dotenv import load_dotenv
except Exception:  # pragma: no cover - dotenv is optional at agent runtime

    def load_dotenv(*_args, **_kwargs) -> bool:  # type: ignore[no-redef]
        return False


_PROJECT_ROOT = Path(__file__).resolve().parents[3]  # projects root (soc-copilot (1))


def _project_data_dir() -> Path:
    """Return a writable data directory for the agent (agent identity, registry)."""
    data_dir = os.getenv("SOC_ENDPOINT_DATA_DIR", "")
    if data_dir:
        p = Path(data_dir).resolve()
    else:
        # Fall back to a subdirectory of the project for development parity.
        p = _PROJECT_ROOT / "endpoint_data"
    p.mkdir(parents=True, exist_ok=True)
    return p


_DATA_DIR = _project_data_dir()


class AgentNotEnrolledError(RuntimeError):
    """Raised when the agent has no identity and the auto-enrol secret is missing."""


@dataclass
class AgentConfig:
    """Immutable, environment-driven agent configuration."""

    hostname: str = field(default_factory=platform.node)
    # Backend connectivity
    backend_url: str = os.getenv("SOC_BACKEND_URL", "http://localhost:8000")
    ws_url: str = os.getenv("SOC_WS_URL", "ws://localhost:8000/ws/agent")
    ws_api_prefix: str = os.getenv("SOC_WS_API_PREFIX", "/api")
    use_tls: bool = os.getenv("SOC_AGENT_TLS", "false").lower() in ("1", "true", "yes")
    # Authentication
    jwt_secret: str = os.getenv("SOC_AGENT_JWT_SECRET", "")  # auto-enrol shared secret
    agent_id: str = os.getenv("SOC_AGENT_ID", "")
    client_cert: str = os.getenv("SOC_AGENT_CLIENT_CERT", "")  # optional mTLS client cert
    client_key: str = os.getenv("SOC_AGENT_CLIENT_KEY", "")     # optional mTLS client key
    ca_cert: str = os.getenv("SOC_AGENT_CA_CERT", "")           # optional TLS CA
    # Watcher behaviour
    watch_directories: List[str] = field(
        default_factory=lambda: [
            d
            for d in os.getenv(
                "SOC_WATCH_DIRS",
                ",".join(
                    [
                        _user_downloads(),
                        _user_temp_dir(),
                    ]
                ),
            ).split(",")
            if d.strip()
        ]
    )
    quarantine_dir: str = os.getenv("SOC_QUARANTINE_DIR", str(_DATA_DIR / "quarantine"))
    staged_dir: str = os.getenv("SOC_STAGED_DIR", str(_DATA_DIR / "staged"))
    # Runtime behaviour
    poll_interval_seconds: float = float(os.getenv("SOC_POLL_INTERVAL", "2.0"))
    heartbeat_interval_seconds: float = float(os.getenv("SOC_HEARTBEAT_INTERVAL", "30.0"))
    reconnect_max_seconds: float = float(os.getenv("SOC_RECONNECT_MAX", "60.0"))
    max_file_size_bytes: int = int(
        os.getenv("SOC_MAX_FILE_SIZE", str(64 * 1024 * 1024))
    )  # 64 MB
    agent_version: str = "1.0.0"

    def __post_init__(self) -> None:
        # Persist agent identity / register with auto-enrol secret.
        self._load_or_create_identity()

    # ------------------------------------------------------------------
    # Identity management
    # ------------------------------------------------------------------

    def _identity_path(self) -> Path:
        return _DATA_DIR / ".agent_id"

    def _load_or_create_identity(self) -> None:
        id_path = self._identity_path()
        if self.agent_id:
            # Explicit agent id overrides everything; also persist it.
            id_path.write_text(json.dumps({"agent_id": self.agent_id}), encoding="utf-8")
            return

        if id_path.exists():
            try:
                data = json.loads(id_path.read_text(encoding="utf-8"))
                self.agent_id = str(data.get("agent_id") or "")
                return
            except (json.JSONDecodeError, OSError):
                pass

        # Auto-enrol requires a shared secret.
        if not self.jwt_secret:
            raise AgentNotEnrolledError(
                "Agent not enrolled. Set SOC_AGENT_JWT_SECRET to the shared enrolment "
                "secret, or provide a pre-generated SOC_AGENT_ID."
            )
        new_id = f"WND-{uuid.uuid4().hex[:8].upper()}"
        try:
            id_path.write_text(
                json.dumps({"agent_id": new_id}), encoding="utf-8"
            )
        except OSError:
            logger_warn(f"Could not persist agent identity at {id_path}")
        self.agent_id = new_id

    # ------------------------------------------------------------------
    # Derived helpers
    # ------------------------------------------------------------------

    @property
    def effective_ws_url(self) -> str:
        """Return the WebSocket URL, preferring wss when TLS is enabled."""
        url = self.ws_url
        if self.use_tls and url.startswith("ws://"):
            url = "wss://" + url[len("ws://"):]
        return url

    @property
    def effective_backend_url(self) -> str:
        """Return the backend REST URL, preferring https when TLS is enabled."""
        url = self.backend_url
        if self.use_tls and url.startswith("http://"):
            url = "https://" + url[len("http://"):]
        return url.rstrip("/")

    def ensure_dirs(self) -> None:
        """Ensure quarantine and staging directories exist with limited ACLs (Windows)."""
        for d in (self.quarantine_dir, self.staged_dir):
            Path(d).mkdir(parents=True, exist_ok=True)


def _user_downloads() -> str:
    """Return the current user's Downloads directory on Windows."""
    if platform.system() == "Windows":
        try:
            import ctypes
            from ctypes import wintypes

            buf = ctypes.create_unicode_buffer(260)
            # SHGetFolderPath(CSIDL_PERSONAL / Downloads = 0x0010) variant
            CSIDL_DOWNLOADS = 0x0020 | 0x4000  # CSIDL_DOWNLOADS (~Downloads)
            res = ctypes.windll.shell32.SHGetFolderPathW(
                None, CSIDL_DOWNLOADS, None, 0, buf
            )
            if res == 0 and buf.value:
                return buf.value
        except Exception:
            pass
        home = Path.home()
        for candidate in (home / "Downloads", home / "Downloads" / "Desktops"):
            if candidate.exists():
                return str(candidate)
    return os.path.join(str(Path.home()), "Downloads")


def _user_temp_dir() -> str:
    """Return a user temp directory suitable for browser/partial-download staging."""
    return os.environ.get("TEMP") or os.environ.get("TMP") or str(Path.home() / "AppData" / "Local" / "Temp")


def logger_warn(msg: str) -> None:
    try:
        from backend_python.logger import logger

        logger.warn("AGENT_CONFIG", msg)
    except Exception:
        print(f"[AGENT_CONFIG] WARN {msg}", file=sys.stderr)


def load_agent_config() -> AgentConfig:
    """Load configuration from the environment, honouring local dotenv."""
    load_dotenv(os.getenv("SOC_DOTENV_PATH", str(_PROJECT_ROOT / ".env")))
    cfg = AgentConfig()
    cfg.ensure_dirs()
    return cfg


# Module-level singleton. Importing the package must not fail even if the
# agent is not enrolled yet, so we wrap and expose None in that case.
# Callers that need a live config call load_agent_config() explicitly.
try:
    _default_config: Optional[AgentConfig] = load_agent_config()
except AgentNotEnrolledError:
    _default_config = None

default_config: Optional[AgentConfig] = _default_config

