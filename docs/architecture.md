# SOC Copilot Architecture Specification
## Phase 1: Project Initialization

This document outlines the architectural blueprint, security postures, and multi-agent topology designed for the **SOC Copilot - AI-Powered Cyber Attack Investigation Assistant**.

---

## 1. Core Architecture Pattern
SOC Copilot operates on a modern full-stack multi-tier structure:
1. **Frontend Tier (React & TypeScript)**: An interactive, animated "Dark SOC Dashboard" optimized for security operations. Provides live telemetry feeds, graph connections, blast radius visualizations, and decision controls.
2. **Orchestration Tier (Agent Graph)**: A modular state machine mimicking **LangGraph**, where nodes correspond to dedicated analytical Agents and edges dictate the sequence of evaluation. 
3. **Defense Tier (PII Masking & Human-in-the-Loop)**: Security middleware enforcing zero-trust constraints. Highly sensitive fields are automatically masked during log capture, and any critical containment action holds execution until an explicit authorization token is supplied by a Human Analyst.

---

## 2. Multi-Agent Network (LangGraph Design)
Agents communicate through a **Shared State Struct (`IncidentState`)** containing logs, timeline arrays, threat predictions, extracted IOC lists, and auditor traces.

The agents involved in Phase 1 include:
- **Supervisor Agent**: The coordinator managing routing states, executing loop transitions, and applying security hold gates when analyst approvals are outstanding.
- **Triage Agent**: Categorizes incident logs into severity tiers (CRITICAL, HIGH, MEDIUM, LOW) and assesses business impact.
- **IOC Enrichment Agent**: Extracts indicators (IPs, hashes, domains) and query threat-intel repositories (VirusTotal, AbuseIPDB) to assign reputation.
- **MITRE Mapping Agent**: Aligns observed indicators against known adversarial tactics and techniques (T1059, T1105).
- **Investigation Agent**: Runs a **ReAct** (Reasoning + Action) execution loop, formulating and testing hypotheses against raw log telemetry.
- **Attack Story Generator Agent**: Compiles chronological narratives describing initial access, lateral movement, persistence, and impact vectors.
- **Threat Prediction Agent**: Calculates statistical likelihood for subsequent adversarial moves (e.g. LSASS dumping).
- **Purple Team Agent**: Builds defensive detection rules in **Sigma** and **YARA** to patch gaps.
- **Reporting Agent**: Compiles executive summaries and detailed technical post-mortems in PDF-ready Markdown formats.

---

## 3. Security posture & Hardening Guidelines
- **PII Scrubbing**: All logs parsed by backend endpoints pass through Regex scrubbing mechanisms targeting emails, bearer credentials, database connection strings, and administrative secrets.
- **Human approval checkpoints**: Any destructive containment action (such as network host isolation or user account locking) is labeled inside `approvalsRequired` in the state. The Supervisor suspends node processing until the specific action is verified by an analyst's decision trigger.
- **Enterprise auditability**: Every agent execution produces audit telemetry logged permanently under `/logs/soc_copilot.log`.

---

## 4. Run Instructions
### Developer Development Mode (Local Live Sandbox)
```bash
npm run dev
```
Serves React frontend and custom full-stack Express routing on port `3000` with hot-reloading configurations.

### Production Docker Composition Deployment
```bash
docker-compose -f docker/docker-compose.yml up --build
```
Provisions:
- React Web App on `http://localhost:3000`
- Python FastAPI server on `http://localhost:8000`
- PostgreSQL relational database on port `5432`
- Redis cache & session coordinator on port `6379`
