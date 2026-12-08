"""
SOC Copilot - Endpoint Agent Service
====================================
Orchestrates the download watcher and the WebSocket client into a single
continuously-running endpoint agent.

Responsibilities:
    - Start the download watcher (interception + staging/quarantine)
    - Start the secure WebSocket client to the SOC Copilot backend
    - Push intercepted download events + telemetry to the backend
    - Handle server-issued commands via an allow-listed dispatcher
    - Graceful shutdown with signal handling
"""
from __future__ import annotations

import json
import platform
import signal
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from backend_python.logger import logger

from backend_python.endpoint_agent.agent.agent_config import AgentConfig
from backend_python.endpoint_agent.agent.download_watcher import (
    DownloadIntercepted,
    DownloadWatcher,
)
from backend_python.endpoint_agent.agent.file_metadata import collect_file_metadata
from backend_python.endpoint_agent.agent.ws_client import AgentWebSocketClient

# Allow-listed server commands the agent will honour.
_ALLOWED_COMMANDS = {
    "ping",          # liveness check
    "status",        # report agent status
    "scan_file",     # run metadata collection on a staged file
    "heartbeat",     # hint to send a heartbeat
    "list_staged",   # list currently staged files
}


class EndpointAgentService:
    """Top-level orchestrator for the standalone endpoint agent."""

    def __init__(self, config: AgentConfig) -> None:
        self._config = config
        self._stop_event = threading.Event()
        self._watcher: Optional[DownloadWatcher] = None
        self._ws: Optional[AgentWebSocketClient] = None
        self._start_time = time.time()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the watcher and WebSocket client."""
        self._ws = AgentWebSocketClient(
            self._config.effective_ws_url,
            agent_id=self._config.agent_id,
            hostname=self._config.hostname,
            secret=self._config.jwt_secret,
            heartbeat_interval=self._config.heartbeat_interval_seconds,
            reconnect_max_seconds=self._config.reconnect_max_seconds,
            use_tls=self._config.use_tls,
            client_cert=self._config.client_cert or None,
            client_key=self._config.client_key or None,
            ca_cert=self._config.ca_cert or None,
            on_message=self._handle_server_message,
            on_connect=self._on_connect,
            on_disconnect=self._on_disconnect,
        )

        self._watcher = DownloadWatcher(
            self._config.watch_directories,
            self._config.staged_dir,
            agent_id=self._config.agent_id,
            hostname=self._config.hostname,
            on_intercept=self._on_intercept,
            poll_interval=self._config.poll_interval_seconds,
            max_file_size=self._config.max_file_size_bytes,
        )

        self._ws.start()
        self._watcher.start()
        logger.info(
            "AGENT_SERVICE",
            "Endpoint agent started",
            {
                "agent_id": self._config.agent_id,
                "hostname": self._config.hostname,
                "ws_url": self._config.effective_ws_url,
                "watch_dirs": self._config.watch_directories,
                "staged_dir": self._config.staged_dir,
            },
        )

    def stop(self) -> None:
        """Gracefully stop the agent."""
        self._stop_event.set()
        if self._watcher is not None:
            self._watcher.stop()
        if self._ws is not None:
            self._ws.stop()
        logger.info("AGENT_SERVICE", "Endpoint agent stopped")

    def run_forever(self) -> None:
        """Block until the stop event (or a SIGINT/SIGTERM) is raised."""
        self._install_signal_handlers()
        logger.info(
            "AGENT_SERVICE",
            "Agent running. Press Ctrl+C to stop.",
        )
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(1.0)
        except KeyboardInterrupt:
            logger.info("AGENT_SERVICE", "KeyboardInterrupt received")
        finally:
            self.stop()

    # ------------------------------------------------------------------
    # Event callbacks
    # ------------------------------------------------------------------

    def _on_connect(self) -> None:
        logger.info("AGENT_SERVICE", "WebSocket connected to backend")
        self._send_status()

    def _on_disconnect(self, reason: str) -> None:
        logger.warn("AGENT_SERVICE", f"WebSocket disconnected: {reason}")

    def _on_intercept(self, intercepted: DownloadIntercepted) -> None:
        """Handle a newly intercepted download: collect metadata + push event."""
        try:
            metadata = collect_file_metadata(intercepted.staged_path)
            event = {
                **intercepted.to_dict(),
                "metadata": metadata.to_dict(),
            }
            if self._ws is not None:
                self._ws.send_event("download.intercepted", event)
            logger.info(
                "AGENT_SERVICE",
                f"Intercepted {intercepted.file_name} ({metadata.sha256[:16]}...)",
                {"event_id": intercepted.event_id, "size": intercepted.size},
            )
        except Exception as exc:
            logger.error("AGENT_SERVICE", f"Failed to process interception: {exc}")

    # ------------------------------------------------------------------
    # Server command dispatch
    # ------------------------------------------------------------------

    def _handle_server_message(self, msg: Dict[str, Any]) -> None:
        """Dispatch an inbound server command through the allow-list."""
        if not isinstance(msg, dict):
            return
        msg_type = msg.get("type", "")
        if msg_type == "auth.ok":
            logger.info("AGENT_SERVICE", "Backend acknowledged agent authentication")
            return
        if msg_type == "command":
            command = msg.get("command", "")
            if command not in _ALLOWED_COMMANDS:
                logger.warn("AGENT_SERVICE", f"Ignoring unknown command: {command}")
                return
            self._dispatch_command(command, msg.get("payload", {}))
        # Ignore other message types.

    def _dispatch_command(self, command: str, payload: Dict[str, Any]) -> None:
        logger.info("AGENT_SERVICE", f"Handling server command: {command}")
        if command == "ping":
            self._send_status()
        elif command == "status":
            self._send_status()
        elif command == "heartbeat":
            self._send_heartbeat()
        elif command == "scan_file":
            path = payload.get("staged_path", "")
            if path and self._ws is not None:
                try:
                    metadata = collect_file_metadata(path)
                    self._ws.send_event("download.scanned", {"path": path, "metadata": metadata.to_dict()})
                except Exception as exc:
                    logger.error("AGENT_SERVICE", f"scan_file failed: {exc}")
        elif command == "list_staged":
            self._send_status()

    # ------------------------------------------------------------------
    # Outbound telemetry
    # ------------------------------------------------------------------

    def _send_status(self) -> None:
        if self._ws is None:
            return
        self._ws.send_event(
            "agent.status",
            {
                "agent_version": self._config.agent_version,
                "uptime_seconds": int(time.time() - self._start_time),
                "watch_directories": self._config.watch_directories,
                "staged_dir": self._config.staged_dir,
                "os": platform.system(),
                "os_release": platform.release(),
                "connected": self._ws.connected,
            },
        )

    def _send_heartbeat(self) -> None:
        if self._ws is None:
            return
        self._ws.send_event(
            "agent.heartbeat",
            {
                "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                "agent_id": self._config.agent_id,
            },
        )

    # ------------------------------------------------------------------
    # Signal handling
    # ------------------------------------------------------------------

    def _install_signal_handlers(self) -> None:
        try:
            signal.signal(signal.SIGINT, self._signal_handler)
            signal.signal(signal.SIGTERM, self._signal_handler)
        except (ValueError, AttributeError):
            # Not on the main thread or platform lacks SIGTERM; ignore.
            pass

    def _signal_handler(self, _signum: int, _frame: Any) -> None:
        logger.info("AGENT_SERVICE", "Shutdown signal received")
        self._stop_event.set()
