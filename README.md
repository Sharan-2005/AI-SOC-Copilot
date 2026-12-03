# 🛡️ AI SOC Copilot — Beginner-Friendly Setup & User Guide

**AI SOC Copilot** is an intelligent, full-stack **Security Operations Center (SOC)** platform built with **FastAPI**, **React**, **Supabase PostgreSQL**, **Google Gemini AI**, **VirusTotal**, and **Scapy/Npcap**.

It monitors and analyzes security logs and live network traffic in one place:
- **Uploads & reads security logs** (`.log`, `.txt`, `.json`, `.ndjson`, `.csv`, `.xml`, Syslog, Apache, Nginx, Suricata EVE, Wazuh, Zeek)
- **Detects attacks automatically** using 7 deterministic security rules (`RULE_01` to `RULE_07`)
- **Groups related alerts into incidents** with timelines and **MITRE ATT&CK** mappings
- **Checks IP/Domain/Hash reputation** with **VirusTotal** (and optional AbuseIPDB)
- **Explains alerts & answers analyst questions** with **Google Gemini AI**
- **Monitors live ICMP ping floods (DoS / DDoS)** targeting your protected server IPs.

---

## 📋 What You Need Before Starting (Prerequisites)

Install these tools on your laptop before running the project:

1. **Git** — [Download Git](https://git-scm.com/downloads)
2. **Python (3.10 to 3.14)** — [Download Python](https://www.python.org/downloads/)
   - *Important on Windows:* Check **"Add python.exe to PATH"** during installation.
3. **Node.js (18 or newer) & npm** — [Download Node.js](https://nodejs.org/)
4. **Supabase PostgreSQL Database** (free tier works great) — [https://supabase.com/](https://supabase.com/)
   - *(Or any local PostgreSQL 15+ database)*
5. **Google Gemini API Key** — Get one free at [Google AI Studio](https://aistudio.google.com/)
6. **VirusTotal API Key** — Get one free at [VirusTotal](https://www.virustotal.com/)
7. **Npcap (Windows only, needed for live ICMP packet sniffing)** — [Download Npcap](https://npcap.com/#download)
   - During setup, check **"Install Npcap in WinPcap API-compatible Mode"**.
   - *Note:* Even without Npcap, log uploads, AI Copilot, VirusTotal, and the built-in ICMP simulation mode still work!

---

## 🚀 Step-by-Step Instructions to Run the Project

Follow these 5 steps in order on **Windows PowerShell**.

### Step 1: Download the Project

```powershell
git clone https://github.com/Sharan-2005/AI-SOC-Copilot.git
cd AI-SOC-Copilot
```

---

### Step 2: Create Your `.env` Configuration File

In the **main project folder** (`AI-SOC-Copilot/`), create a file named `.env` (you can copy `.env.example` as a starting point) and paste your credentials:

```env
# Database (Supabase PostgreSQL connection string)
DATABASE_URL=postgresql://postgres.[your_ref]:[your_password]@aws-0-[region].pooler.supabase.com:6543/postgres

# Google Gemini AI
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.5-flash-lite

# VirusTotal Threat Intelligence
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here

# Optional AbuseIPDB
ABUSEIPDB_API_KEY=

# Live ICMP Monitoring (Phase 5)
ICMP_MONITOR_ENABLED=true
ICMP_WINDOW_SECONDS=10
ICMP_SUSPICIOUS_THRESHOLD=100
ICMP_DOS_THRESHOLD=300
ICMP_DDOS_THRESHOLD=500
ICMP_UNIQUE_SOURCE_THRESHOLD=10
PROTECTED_TARGET_IPS=127.0.0.1
```

> 🔒 **Security Tip:** Never upload or share your `.env` file. It is listed in `.gitignore` so Git will ignore it automatically.

---

### Step 3: Set Up & Start the Backend (Terminal 1)

Open **PowerShell Terminal 1** inside the `AI-SOC-Copilot` folder and run these commands one by one:

```powershell
# 1. Go to the backend folder
cd backend

# 2. Create a Python virtual environment
python -m venv .venv

# 3. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 4. Install Python libraries
pip install -r requirements.txt

# 5. Create database tables & seed MITRE ATT&CK techniques
python -m app.database.init_db

# 6. Start the FastAPI backend server
uvicorn app.main:app --reload --port 8000
```

> **macOS / Linux users:** Replace step 3 with `source .venv/bin/activate`.

✅ **Wait until you see:**
`Uvicorn running on http://127.0.0.1:8000`

You can test the backend in your browser:
- Health Check: `http://127.0.0.1:8000/api/health`
- Interactive API Docs (Swagger): `http://127.0.0.1:8000/docs`

**Keep Terminal 1 open!**

---

### Step 4: Set Up & Start the Frontend (Terminal 2)

Open a **second PowerShell Terminal** inside the `AI-SOC-Copilot` folder and run:

```powershell
# 1. Go to the frontend folder
cd frontend

# 2. Install JavaScript dependencies
npm install

# 3. Start the React dashboard
npm run dev
```

✅ **Wait until you see:**
`Local: http://localhost:5173/`

**Keep Terminal 2 open!**

---

### Step 5: Open the SOC Dashboard

Open your browser (Chrome/Edge) and go to:

👉 **`http://localhost:5173`**

*(The frontend automatically forwards all `/api` requests to the backend running on port `8000`.)*

---

## 🧭 Quick Walkthrough of Every Page in the App

Once the app is open in your browser, you can explore these sections from the left sidebar:

1. **Overview (`/`)**
   - Shows total events, active alerts, critical alerts, open incidents, severity charts, and a live status bar for Supabase, Gemini, VirusTotal, and ICMP.
   - Includes a **Demo Simulator** button to quickly generate sample attacks (Brute Force, Port Scan, Web Attack, ICMP DoS/DDoS) for demonstration.
2. **Log Ingestion (`/upload`)**
   - Drag and drop log files (`.log`, `.txt`, `.json`, `.ndjson`, `.csv`, `.xml`) or click one of the built-in **Sample Log Presets** (Linux Auth Log, Apache/Nginx Log, Suricata EVE NDJSON) to see instant parsing, normalization, and alert generation.
3. **Live Network Monitor (`/icmp`)**
   - Click **Start Real Capture** to sniff live ICMP packets on your network adapter (requires Npcap on Windows).
   - **Important:** Outgoing pings from your laptop (like `ping 8.8.8.8`) are marked as **Egress (Excluded)** so they do **not** trigger false DoS alerts. Only incoming Echo Requests targeting your `PROTECTED_TARGET_IPS` are evaluated for `RULE_06` / `RULE_07`.
   - Use **Local Test / Simulation** inside the expandable drawer to safely demonstrate DoS/DDoS detection without flooding real networks.
4. **Alerts (`/alerts`) & Alert Details (`/alerts/:id`)**
   - Inspect alerts, change status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`), check **VirusTotal IP reputation**, and click **Analyze with Gemini** for an evidence-grounded AI explanation.
5. **Incidents (`/incidents`) & Incident Details (`/incidents/:id`)**
   - View multi-stage correlated alerts in a chronological timeline and click **Generate AI Summary** for kill-chain analysis.
6. **Event Stream (`/events`)**
   - Filter normalized security events by IP, type, or source and inspect raw JSON payloads.
7. **Detection Rules (`/rules`) & MITRE ATT&CK (`/mitre`)**
   - View all 7 backend detection rules (`RULE_01`–`RULE_07`), their exact trigger conditions, and mapped MITRE ATT&CK techniques.
8. **AI Copilot (`/copilot`)**
   - Chat in plain English (e.g., *"Explain alert #1"*, *"Why was this IP flagged?"*, *"What should I investigate next?"*).
   - Responses clearly separate **Observed Facts**, **Threat Intelligence**, and **Recommendations**. If Gemini is offline or rate-limited, it cleanly falls back to deterministic database evidence.
9. **System Health (`/system`)**
   - Click **Run Live Probe** to verify live connectivity to Supabase, Google Gemini, VirusTotal, the Detection Engine, and Npcap/ICMP capture.

---

## 🧪 Running Tests (Optional)

### Backend Tests (47 tests)
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest tests/ -v
```

### Frontend Tests & Production Build
```powershell
cd frontend
npm test
npm run build
```

---

## 🛠️ Common Troubleshooting

- **PowerShell says `Activate.ps1 cannot be loaded because running scripts is disabled`:**
  Run this once in PowerShell, then activate again:
  ```powershell
  Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
  ```
- **Frontend shows `Offline` or cannot reach backend:**
  Make sure **Terminal 1 (Backend)** is running on port `8000` before using the frontend.
- **Live ICMP capture says Npcap is unavailable:**
  Install [Npcap](https://npcap.com/#download) with **WinPcap API-compatible Mode**, then restart your terminal and backend. You can still use **Local Test / Simulation** without Npcap.
- **Monitoring a remote website or cloud server for ICMP floods:**
  A personal laptop cannot see packets sent from the Internet to a remote server. To monitor a remote website, run the backend sensor directly on that server (or on a gateway TAP/SPAN mirror port) and set `PROTECTED_TARGET_IPS` to the server's IP.
- **Gemini returns `RATE LIMITED`:**
  Google's free tier has per-model rate limits. Using `GEMINI_MODEL=gemini-3.5-flash-lite` in `.env` avoids `gemini-3.8-flash` daily limits, and the app automatically provides deterministic evidence-based analysis whenever Gemini is unavailable.

---

## 📁 Project Folder Structure

```text
AI-SOC-Copilot/
├── backend/                # FastAPI API, parsers, detection rules, Gemini & VirusTotal, ICMP monitor
│   ├── app/
│   │   ├── ai/             # Gemini client, read-only evidence tools, alert/incident/chat analyzer
│   │   ├── database/       # PostgreSQL connection & table/MITRE initialization
│   │   ├── detection/      # Deterministic rules (RULE_01–RULE_07) & incident correlator
│   │   ├── ingestion/      # File detector, parsers (JSON, CSV, XML, Zeek, Apache/Nginx, Syslog), normalizer
│   │   ├── integrations/   # VirusTotal & AbuseIPDB threat intelligence clients
│   │   ├── models/         # SQLAlchemy ORM models
│   │   ├── routers/        # FastAPI REST endpoints
│   │   └── services/       # Real Scapy/Npcap ICMP packet monitor & isolated simulator
│   └── tests/              # Automated pytest test suite (47 tests)
├── frontend/               # React + Vite + Tailwind + Recharts SOC console
│   └── src/
│       ├── pages/          # Overview, Log Ingestion, ICMP Monitor, Alerts, Incidents, Rules, MITRE, AI Copilot, Health
│       └── test/           # Vitest UI test suite
├── database/               # SQL schema, seed data, and migration scripts
└── docs/                   # API reference and setup guides
```
