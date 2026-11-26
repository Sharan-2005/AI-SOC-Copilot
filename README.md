# AI SOC Copilot — Intelligent Security Operations Center Platform

An end-to-end, full-stack Security Operations Center (SOC) platform combining universal security log ingestion, deterministic rule-based threat detection (`RULE_01`–`RULE_07`), MITRE ATT&CK alignment, temporal incident correlation, VirusTotal & AbuseIPDB threat intelligence, live target-filtered ICMP DoS/DDoS monitoring, and evidence-grounded investigation with Google Gemini.

---

## Core Capabilities (Phases 1–5)

1. **Universal Log Ingestion & Normalization (Phase 1)**:
   - Supports `.log`, `.txt`, `.json`, `.ndjson`, `.csv`, `.xml`, Linux Auth / Syslog, Apache, Nginx, Suricata EVE, Wazuh JSON, and Zeek TSV/JSON logs.
   - Normalizes timestamps (UTC), IPs, ports, event types, and severities while preserving raw payloads in Supabase PostgreSQL.
   - Tracks total, successful, and failed records without crashing on malformed inputs.
2. **Deterministic Detection Engine (Phase 2)**:
   - `RULE_01_BRUTE_FORCE` (`T1110`) — Brute force failed authentication detection
   - `RULE_02_PORT_SCAN` (`T1046`) — Multi-port network scanning detection
   - `RULE_03_SUSPICIOUS_COMMAND` (`T1059`) — Suspicious command execution detection
   - `RULE_04_WEB_ATTACK` (`T1190`) — SQL injection, XSS, and path traversal detection
   - `RULE_05_PRIVILEGE_ESCALATION` (`T1548`) — Privilege escalation indicators (`sudo`, `/etc/sudoers`)
   - `RULE_06_ICMP_DOS` — Single/concentrated-source ICMP flood detection (Network Availability)
   - `RULE_07_ICMP_DDOS` — Distributed multi-source ICMP flood detection (Network Availability)
3. **Incident Correlation & MITRE ATT&CK (Phase 3)**:
   - Groups related alerts by source IP and time window into consolidated incidents with dynamic severity, confidence scoring, and chronological attack timelines.
4. **AI SOC Copilot & Threat Intelligence (Phase 4)**:
   - **Google Gemini (`google-genai`)**: Evidence-grounded alert explanation, incident synthesis, and natural-language Q&A separating **Observed Facts**, **Threat Intelligence**, and **Recommendations**, with deterministic fallback when Gemini is unavailable.
   - **VirusTotal (and optional AbuseIPDB)**: IP, domain, and file-hash reputation lookups with PostgreSQL caching, rate-limit handling, and automatic private/loopback IP protection.
5. **Live Target-Specific ICMP Monitoring (Phase 5)**:
   - Real-time Scapy/Npcap packet capture with directional classification (Protected Inbound vs. Outgoing Egress such as `ping 8.8.8.8`, Echo Replies, and Unrelated Traffic).
   - Configurable `PROTECTED_TARGET_IPS`, sliding time window analysis, and strictly isolated Local Test / Simulation mode.

---

## Prerequisites (Windows)

1. **Python 3.10–3.14** (`Add python.exe to PATH`)
2. **Node.js 18+ & npm**
3. **Supabase PostgreSQL** (or local PostgreSQL 15+ — Docker is not required)
4. **Npcap (for live ICMP packet capture on Windows)**: [https://npcap.com/#download](https://npcap.com/#download) (enable *"Install Npcap in WinPcap API-compatible Mode"*).

---

## Quick Start (Windows PowerShell)

### 1. Configure `.env`
Copy `.env.example` to `.env` in the project root and populate:
- `DATABASE_URL` (Supabase PostgreSQL URI)
- `GEMINI_API_KEY` and `GEMINI_MODEL=gemini-3.8-flash`
- `VIRUSTOTAL_API_KEY`
- `PROTECTED_TARGET_IPS=127.0.0.1` (or your protected server IP)

### 2. Terminal 1 — Start Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.database.init_db
uvicorn app.main:app --reload --port 8000
```
- API Docs: `http://127.0.0.1:8000/docs`
- Health Probe: `http://127.0.0.1:8000/api/health`

### 3. Terminal 2 — Start Frontend
```powershell
cd frontend
npm install
npm run dev
```
- Open `http://localhost:5173`

---

## Live ICMP Sensor Deployment Note

- **Local host testing**: Run with Npcap on your Windows machine and configure `PROTECTED_TARGET_IPS` to your host IP or `127.0.0.1`. Outgoing pings (e.g., `ping 8.8.8.8`) are excluded from DoS alerts.
- **Remote website / server monitoring**: A personal laptop cannot observe inbound Internet packets reaching a remote server. Deploy the backend sensor directly on the protected server or on an authorized network TAP/SPAN port at the target gateway.

---

## Testing & Verification

### Backend & End-to-End Integration Tests
```powershell
cd backend
pytest tests/ -v
```

### Frontend Tests & Production Build
```powershell
cd frontend
npm test
npm run build
```

---

## Security Practices

- `.env` is excluded via `.gitignore`; `.env.example` contains placeholders only.
- API keys (`GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`) stay strictly on the backend and are never exposed to React or logged in error messages.
- Private/loopback IP addresses are never sent to external Threat Intelligence APIs.
- Uploaded log payloads are sanitized and framed as untrusted data to protect against prompt injection.
