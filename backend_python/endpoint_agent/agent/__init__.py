"""
SOC Copilot - Windows Endpoint Agent package.

Contains the standalone, continuously-running Windows EDR agent that
intercepts downloads, collects file metadata, stages quarantines, and
streams telemetry to the SOC Copilot backend over a secure WebSocket.

Modules:
    agent_config     - Environment-driven agent configuration
    file_metadata    - File metadata / hashing / signature / browser / user collection
    download_watcher - Download interception + ACL quarantine staging
    ws_client        - Secure WebSocket client (JWT + TLS) with heartbeat
    agent_service    - Orchestrates watcher + WS with reconnection
    agent_main       - CLI entry point
"""

