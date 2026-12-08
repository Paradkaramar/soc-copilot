# SOC Copilot → Enterprise EDR Platform — Build Tracker

## PHASE 1 — Standalone Windows Endpoint Agent  ✅ COMPLETE
- [x] `endpoint_agent/agent/__init__.py` — package marker
- [x] `endpoint_agent/agent/agent_config.py` — agent env config (backend URL, JWT, paths)
- [x] `endpoint_agent/agent/file_metadata.py` — file metadata / hashes / signature / browser / user
- [x] `endpoint_agent/agent/download_watcher.py` — watchdog download interception + ACL quarantine staging
- [x] `endpoint_agent/agent/ws_client.py` — secure WebSocket client (JWT + TLS) with heartbeat + telemetry
- [x] `endpoint_agent/agent/agent_service.py` — orchestrates watcher + WS + reconnection
- [x] `endpoint_agent/agent/agent_main.py` — CLI entry point (run / install-service / status)
- [x] Update `backend_python/endpoint_agent/__init__.py` exports

## PHASE 2 — Enhanced Download Inspection Pipeline
- [ ] Windows Defender scan (MpCmdRun) integration
- [ ] Sysmon/OSQuery correlation
- [ ] Embedded IOC extraction (URLs, domains, IPs, registry keys, mutexes, PS commands)
- [ ] Expand threat intel: ThreatFox, GreyNoise, URLHaus, Shodan, Censys + local IOC cache

## PHASE 3 — Grok AI Analysis Contract + Decision Engine
- [ ] Full 20+ field Grok JSON contract
- [ ] Decision engine thresholds (<=30 allow, 31-70 approval, >70 block)

## PHASE 4 — Automatic Report Generation
- [ ] reports/ : PDF, HTML, Markdown, JSON
- [ ] Auto-generate on blocked file; downloadable from dashboard

## PHASE 5 — Backend API + WebSocket Server
- [ ] EDR routes: live downloads, blocked files, quarantine, endpoint status, active threats, history, notifications, reports
- [ ] WebSocket server for real-time push

## PHASE 6 — React EDR Dashboard
- [ ] Dashboard views wired to new API/WS

## PHASE 7 — Security Hardening
- [ ] JWT + RBAC across EDR endpoints, TLS WS, encrypted agent config, full audit trail, secure env vars
