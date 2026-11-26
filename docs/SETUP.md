# AI SOC Copilot – Setup & Installation Guide (Windows & Linux)

This guide explains how to set up and run the AI SOC Copilot locally without Docker.

---

## 1. Prerequisites

- **Python**: Version 3.10 to 3.14 (with `python` added to PATH on Windows)
- **Node.js & npm**: Version 18.0 or newer
- **Supabase PostgreSQL** (or PostgreSQL 15+ instance)
- **Npcap (Windows Live Packet Capture only)**: Download from [https://npcap.com/#download](https://npcap.com/#download) and enable *"Install Npcap in WinPcap API-compatible Mode"*.

---

## 2. Configure Environment (`.env`)

Copy `.env.example` to `.env` in the repository root and set:
- `DATABASE_URL`: Your Supabase PostgreSQL connection string
- `GEMINI_API_KEY`: Google AI Studio API key (`GEMINI_MODEL=gemini-3.8-flash`)
- `VIRUSTOTAL_API_KEY`: VirusTotal API v3 key
- `ABUSEIPDB_API_KEY`: (Optional) AbuseIPDB API v2 key
- `PROTECTED_TARGET_IPS`: Comma-separated list of protected server IPs (e.g., `127.0.0.1` or your protected server IP)

> Never commit `.env` to Git.

---

## 3. Database Schema & Migrations

Tables and baseline MITRE ATT&CK techniques (`T1110`, `T1046`, `T1059`, `T1071`, `T1190`, `T1078`, `T1548`) are automatically initialized on backend startup via `init_tables()`.

To apply SQL DDL & migrations manually on PostgreSQL / Supabase SQL Editor:
1. Run `database/schema.sql`
2. Run `database/migrations/001_phase4_and_rules_sync.sql`
3. Run `database/seed.sql`

---

## 4. Run Backend (Terminal 1 — Windows PowerShell)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.database.init_db
uvicorn app.main:app --reload --port 8000
```

- Health check: `http://127.0.0.1:8000/api/health`
- Swagger API Docs: `http://127.0.0.1:8000/docs`

---

## 5. Run Frontend (Terminal 2 — Windows PowerShell)

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite automatically proxies `/api/*` requests to `http://127.0.0.1:8000`.

---

## 6. Live ICMP Sensor Deployment (Phase 5)

- **Local Testing**: Run on your Windows host with Npcap installed and configure `PROTECTED_TARGET_IPS` to your host IP or `127.0.0.1`. Outgoing pings (such as `ping 8.8.8.8`) are classified as Egress and excluded from DoS alerts.
- **Remote Website / Server Protection**: A personal laptop cannot observe inbound Internet packets reaching a remote website or cloud origin. Deploy the AI SOC Copilot backend sensor directly on the protected server (or on an authorized perimeter TAP/SPAN port) and set `PROTECTED_TARGET_IPS` to the server's real IP.

---

## 7. Running Automated Tests

Backend (from `backend/`):
```powershell
pytest tests/ -v
```

Frontend build & tests (from `frontend/`):
```powershell
npm run build
npm test
```
