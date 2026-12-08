"""Endpoint monitoring package for the Windows EDR security boundary."""

from backend_python.endpoint_agent.monitor import (
    EndpointMonitor,
    endpoint_monitor,
    EndpointEvent,
    collect_endpoint_evidence,
)

from backend_python.endpoint_agent.agent.agent_config import (
    AgentConfig,
    AgentNotEnrolledError,
    default_config,
)
from backend_python.endpoint_agent.agent.download_watcher import (
    DownloadIntercepted,
    DownloadWatcher,
)
from backend_python.endpoint_agent.agent.file_metadata import (
    FileMetadata,
    collect_file_metadata,
)
from backend_python.endpoint_agent.agent.ws_client import (
    AgentWebSocketClient,
    WsCommand,
    build_agent_token,
)
from backend_python.endpoint_agent.agent.agent_service import EndpointAgentService

__all__ = [
    "EndpointMonitor",
    "endpoint_monitor",
    "EndpointEvent",
    "collect_endpoint_evidence",
    "AgentConfig",
    "AgentNotEnrolledError",
    "default_config",
    "DownloadIntercepted",
    "DownloadWatcher",
    "FileMetadata",
    "collect_file_metadata",
    "AgentWebSocketClient",
    "WsCommand",
    "build_agent_token",
    "EndpointAgentService",
]
