<div align="center">
  <img src="https://img.shields.io/badge/SOC_Copilot-AI%20Powered%20Security%20Platform-10b981?style=for-the-badge" alt="SOC Copilot" />
  <p>
    <img src="https://img.shields.io/badge/TypeScript-5.8-blue?style=flat-square" alt="TypeScript" />
    <img src="https://img.shields.io/badge/React-19-green?style=flat-square" alt="React" />
    <img src="https://img.shields.io/badge/Tailwind-4.1-38bdf8?style=flat-square" alt="Tailwind" />
    <img src="https://img.shields.io/badge/Express-4.21-gray?style=flat-square" alt="Express" />
    <img src="https://img.shields.io/badge/PostgreSQL-16-blue?style=flat-square" alt="PostgreSQL" />
  </p>
</div>

# SOC Copilot – AI-Powered Cyber Attack Investigation Assistant

SOC Copilot is a production-grade, full-stack cybersecurity platform that automates security log analysis, IOC extraction, threat intelligence enrichment, attack detection, MITRE ATT&CK mapping, AI-powered investigation, and downloadable report generation. Built for enterprise SOC teams.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Frontend (React)                      │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │
│  │ Auth Module  │ │ Log Upload   │ │ Dashboard & Analytics│ │
│  └──────────────┘ └──────────────┘ └──────────────────────┘ │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │
│  │ IOC Graph    │ │ AI Chat      │ │ Report Generator     │ │
│  └──────────────┘ └──────────────┘ └──────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                    Backend (Express/Node)                    │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │
│  │ Auth & JWT   │ │ Log Parser   │ │ IOC Extractor        │ │
│  └──────────────┘ └──────────────┘ └──────────────────────┘ │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │
│  │ Threat Intel │ │ Attack Detect│ │ Multi-Agent Graph    │ │
│  └──────────────┘ └──────────────┘ └──────────────────────┘ │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │
│  │ AI Engine    │ │ Report Gen   │ │ Chat RAG Assistant   │ │
│  └──────────────┘ └──────────────┘ └──────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
                            │
          ┌─────────────────┼─────────────────┐
          ▼                 ▼                 ▼
┌─────────────────┐ ┌─────────────────┐ ┌─────────────────┐
│  VirusTotal API │ │  AbuseIPDB API  │ │  AlienVault OTX │
└─────────────────┘ └─────────────────┘ └─────────────────┘
          ▼                 ▼                 ▼
┌─────────────────┐ ┌─────────────────┐ ┌─────────────────┐
│  IPinfo API     │ │  URLScan.io API │ │  Grok / Gemini  │
└─────────────────┘ └─────────────────┘ └─────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                    PostgreSQL Database                       │
│  users │ incidents │ iocs │ mitre_mappings │ parsed_logs    │
│  chat_history │ attack_detections │ reports                  │
└─────────────────────────────────────────────────────────────┘
```

## Core Modules

### 1. Authentication & Authorization
- JWT-based authentication
- User registration and login
- Protected API routes
- Role-based access control

### 2. Log Upload & Parsing
- Drag-and-drop file upload
- Supports: Windows Event Logs, Linux Syslogs, Apache/Nginx logs, Firewall logs
- Automatic log normalization into common schema
- Extracts: timestamp, source IP, destination IP, username, event type, severity, process name, URL, domain

### 3. IOC Extraction Engine
- Regex-based extraction of: IPv4, IPv6, URLs, Domains, Email addresses, MD5, SHA1, SHA256 hashes
- Deduplication and normalization

### 4. Threat Intelligence Enrichment
- **AbuseIPDB**: IP reputation and abuse confidence score
- **VirusTotal**: URL, domain, hash, IP analysis
- **AlienVault OTX**: IOC threat lookup and pulse matching
- **IPinfo**: Country, ISP, ASN, geolocation
- **URLScan.io**: URL historical scan data
- Unified threat scoring

### 5. Attack Detection Engine
Detects: Brute Force, Port Scanning, SQL Injection, XSS, Privilege Escalation, Malware Activity, Data Exfiltration
Generates severity levels: Low, Medium, High, Critical

### 6. MITRE ATT&CK Mapping
- Automatic mapping to MITRE ATT&CK techniques
- Heatmap visualization
- Confidence scoring

### 7. AI-Powered Multi-Agent Investigation
- Supervisor Agent: Workflow orchestration
- Triage Agent: Risk scoring and severity classification
- IOC Enrichment Agent: Threat intelligence gathering
- MITRE Mapper Agent: Technique mapping
- Investigation Agent: Hypothesis generation and timeline creation
- Attack Story Agent: Human-readable attack narratives
- Threat Prediction Agent: Predictive adversary vectors
- Purple Team Agent: Defensive rule generation (Sigma, YARA, KQL, Splunk)
- Reporting Agent: Executive and technical report compilation

### 8. AI SOC Chat Assistant
- RAG-based conversational interface
- Context-aware responses using incident data
- Pre-configured analyst prompts

### 9. Incident Timeline
- Chronological event visualization
- Severity-coded timeline entries
- Source attribution

### 10. IOC Relationship Graph
- Interactive network topology
- Nodes: Users, IPs, Domains, Hosts, Incidents
- Relationship mapping with SVG visualization

### 11. Dashboard & Analytics
- Total logs, incidents, critical alerts
- Risk score trends (Recharts)
- MITRE ATT&CK heatmap
- Category breakdown charts
- Attack story timeline

### 12. Risk Scoring Engine
- Multi-factor risk calculation
- Classification: Safe (0-30), Suspicious (31-70), Critical (71-100)

### 13. Report Generator
- PDF-ready HTML reports
- Executive summary
- Threat intelligence tables
- MITRE mapping
- Timeline
- Remediation recommendations

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | React 19, TypeScript, Tailwind CSS 4, Recharts, Motion |
| Backend | Express.js, TypeScript |
| AI | xAI Grok API, Google Gemini API |
| Threat Intel | VirusTotal, AbuseIPDB, AlienVault OTX, IPinfo, URLScan.io |
| Database | PostgreSQL 16 |
| Auth | JWT (JSON Web Tokens) |
| DevOps | Docker, Docker Compose |

## Quick Start

### Prerequisites
- Node.js >= 20
- PostgreSQL >= 16 (or use Docker Compose)
- API keys for threat intelligence services (optional)

### Option 1: Docker Compose (Recommended)

```bash
# Clone the repository
git clone https://github.com/your-org/soc-copilot.git
cd soc-copilot

# Copy environment file
cp .env.example .env

# Edit .env and add your API keys
nano .env

# Start all services
docker-compose up -d

# View logs
docker-compose logs -f backend
```

### Option 2: Manual Setup

```bash
# Install dependencies
npm install

# Set up PostgreSQL
createdb soc_copilot
psql -d soc_copilot -f database/init.sql

# Configure environment
cp .env.example .env
# Edit .env with your settings

# Run database migrations (if using migration tool)
# npm run db:migrate

# Start development server
npm run dev
```

### Option 3: Development with Hot Reload

```bash
# Install dependencies
npm install

# Start development server (Vite HMR + Express)
npm run dev
```

## Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `NODE_ENV` | Environment mode | No (default: development) |
| `PORT` | Server port | No (default: 3000) |
| `DATABASE_URL` | PostgreSQL connection string | Yes (production) |
| `GEMINI_API_KEY` | Google Gemini API key | No |
| `GROK_API_KEY` | xAI Grok API key | No |
| `VIRUSTOTAL_API_KEY` | VirusTotal API key | No |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | No |
| `ALIENVAULT_OTX_API_KEY` | AlienVault OTX API key | No |
| `IPINFO_API_KEY` | IPinfo API token | No |
| `URLSCAN_API_KEY` | URLScan.io API key | No |
| `JWT_SECRET` | JWT signing secret | Yes |
| `JWT_EXPIRES_IN` | JWT expiration time | No (default: 1h) |

## API Endpoints

### Authentication
- `POST /api/auth/register` - Register new user
- `POST /api/auth/login` - Login and get JWT token
- `GET /api/auth/profile` - Get current user profile

### Incidents
- `GET /api/incidents` - List all incidents
- `GET /api/incidents/:id` - Get incident by ID
- `POST /api/incidents` - Create incident from logs
- `GET /api/incidents/:id/logs` - Get parsed logs
- `POST /api/incidents/:id/step` - Execute next agent step
- `POST /api/incidents/:id/approve` - Submit human approval
- `GET /api/incidents/:id/chat` - Get chat history
- `POST /api/incidents/:id/chat` - Send chat message
- `GET /api/incidents/:id/relationship-graph` - Get IOC graph data
- `GET /api/reports/:id/download` - Download incident report

### System
- `GET /api/health` - Health check and status

## Default Credentials

| Username | Password | Role |
|----------|----------|------|
| admin | adminpassword | Lead Security Analyst |

## Project Structure

```
soc-copilot/
├── src/                          # Frontend React application
│   ├── App.tsx                   # Main application component
│   ├── main.tsx                  # React entry point
│   └── index.css                 # Global styles
├── agents/                       # AI Multi-Agent System
│   ├── state.ts                  # TypeScript interfaces
│   ├── graph.ts                  # Agent graph orchestration
│   ├── coordinator.ts            # Agent registration
│   ├── supervisor.ts             # Workflow routing
│   ├── triage.ts                 # Risk scoring agent
│   ├── ioc_enrichment.ts         # IOC extraction agent
│   ├── mitre_mapper.ts           # MITRE ATT&CK mapping
│   ├── investigation.ts          # Investigation engine
│   ├── attack_story.ts           # Attack narrative generator
│   ├── prediction.ts             # Threat prediction
│   ├── purple_team.ts            # Defensive rules generator
│   └── reporting.ts              # Report compilation
├── backend/                      # Express.js backend
│   ├── config.ts                 # Environment configuration
│   ├── logger.ts                 # Enterprise logging
│   ├── api.ts                    # REST API routes
│   ├── ai_engine.ts              # Grok/Gemini AI engine
│   └── threat_intel.ts           # Threat intelligence integrations
├── database/
│   └── init.sql                  # PostgreSQL schema
├── server.ts                     # Express server entry
├── vite.config.ts                # Vite configuration
├── package.json                  # Dependencies
├── docker-compose.yml            # Docker orchestration
├── Dockerfile                    # Production image
├── .env.example                  # Environment template
└── README.md                     # Documentation
```

## Multi-Agent Pipeline

The investigation pipeline follows this flow:

```
Supervisor → Triage → IOC_Enrichment → MITRE_Mapper → 
Investigation_Agent → Attack_Story_Generator → Threat_Prediction → 
Purple_Team → Reporting → Completed
```

Each agent:
1. Receives the current incident state
2. Performs its specialized analysis (using AI)
3. Returns updated state with new findings
4. Logs audit trail entries

## Security Features

- JWT-based authentication
- Rate limiting on all API endpoints
- Input validation and sanitization
- PII masking in logs
- Security audit logging
- CORS protection
- SQL injection prevention (parameterized queries)
- XSS protection in reports

## Development

```bash
# Install dependencies
npm install

# Run TypeScript type checking
npm run lint

# Build for production
npm run build

# Start production server
npm start

# Clean build artifacts
npm run clean
```

## Deployment

### Production with Docker

```bash
# Build and start
docker-compose up -d --build

# Scale backend
docker-compose up -d --scale backend=3

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

### Manual Production

```bash
# Build frontend
npm run build

# Start server
NODE_ENV=production node server.ts
```

## Threat Intelligence Integration

The platform integrates with multiple threat intelligence sources:

| Source | Data Provided |
|--------|--------------|
| VirusTotal | File/URL/Domain/IP reputation, detection counts |
| AbuseIPDB | IP abuse confidence score, ISP, country |
| AlienVault OTX | Pulse matching, threat indicators |
| IPinfo | Geo-location, ASN, ISP, organization |
| URLScan.io | URL scan results, verdicts |

## AI Integration

Supports two AI providers with automatic fallback:

1. **xAI Grok** (primary) - Advanced reasoning and analysis
2. **Google Gemini** (fallback) - Fast inference and JSON mode

The AI engine automatically:
- Falls back if primary provider fails
- Masks sensitive data in prompts
- Returns structured JSON for agent processing

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the Apache-2.0 License. See the LICENSE file for details.

## Support

For issues, questions, or contributions, please open an issue on GitHub.

---

<div align="center">
  <p>Built with security-first principles for enterprise SOC operations</p>
  <p>SOC Copilot v1.0.0</p>
</div>
