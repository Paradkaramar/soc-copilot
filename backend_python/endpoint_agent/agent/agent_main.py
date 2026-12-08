"""
SOC Copilot - Endpoint Agent CLI Entry Point
============================================
Command-line entry point for the standalone Windows Endpoint Agent.

Commands:
    run               Start the agent (watcher + WebSocket client)
    status            Print current agent identity and configuration
    test-metadata     Run file-metadata collection on a sample file (debug)
    install-service   [Windows] Install as a Windows service (best-effort stub)
    help              Show usage

Example:
    python -m backend_python.endpoint_agent.agent.agent_main run
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from pathlib import Path


def _print_banner() -> None:
    print("=" * 60)
    print("SOC COPILOT - WINDOWS ENDPOINT AGENT (Standalone)")
    print("=" * 60)


def _cmd_run(args: argparse.Namespace) -> int:
    from backend_python.endpoint_agent.agent.agent_config import AgentConfig
    from backend_python.endpoint_agent.agent.agent_service import EndpointAgentService

    config = AgentConfig()
    service = EndpointAgentService(config)
    service.start()
    service.run_forever()
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    from backend_python.endpoint_agent.agent.agent_config import AgentConfig

    config = AgentConfig()
    print(json.dumps({
        "agent_id": config.agent_id,
        "hostname": config.hostname,
        "version": config.agent_version,
        "backend_url": config.effective_backend_url,
        "ws_url": config.effective_ws_url,
        "tls": config.use_tls,
        "watch_dirs": config.watch_directories,
        "staged_dir": config.staged_dir,
        "quarantine_dir": config.quarantine_dir,
        "os": platform.system(),
        "os_release": platform.release(),
    }, indent=2))
    return 0


def _cmd_test_metadata(args: argparse.Namespace) -> int:
    from backend_python.endpoint_agent.agent.file_metadata import collect_file_metadata

    path = getattr(args, "file", None)
    if not path:
        print("Error: test-metadata requires --file <path>", file=sys.stderr)
        return 2
    if not Path(path).is_file():
        print(f"Error: not a file: {path}", file=sys.stderr)
        return 2
    metadata = collect_file_metadata(path)
    print(json.dumps(metadata.to_dict(), indent=2, default=str))
    return 0


def _cmd_install_service(args: argparse.Namespace) -> int:
    """Best-effort Windows service install stub (requires NSSM/Sysinternals)."""
    if platform.system() != "Windows":
        print("install-service is Windows-only.", file=sys.stderr)
        return 2
    print("Windows service installation requires a service wrapper (e.g. NSSM).")
    print("Suggested command (as Administrator):")
    print("  nssm install SOCEndpointAgent python -m "
          "backend_python.endpoint_agent.agent.agent_main run")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soc-endpoint-agent",
        description="SOC Copilot standalone Windows Endpoint Agent",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("run", help="Start the agent (watcher + WebSocket client)")
    sub.add_parser("status", help="Print agent identity and configuration")

    tm = sub.add_parser("test-metadata", help="Collect metadata for a file (debug)")
    tm.add_argument("--file", type=str, required=True)

    sub.add_parser("install-service", help="(Windows) Install as a service (stub)")

    args = parser.parse_args(argv)
    _print_banner()

    if args.command == "run":
        return _cmd_run(args)
    if args.command == "status":
        return _cmd_status(args)
    if args.command == "test-metadata":
        return _cmd_test_metadata(args)
    if args.command == "install-service":
        return _cmd_install_service(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
