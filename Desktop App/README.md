# AI SOC Copilot — Windows Desktop Edition

Standalone Windows 10/11 (x64) desktop application packaging the React SOC Console, FastAPI + SQLAlchemy backend (`ai-soc-backend.exe`), and local Windows endpoint monitoring inside an Electron shell and NSIS installer (`AI-SOC-Copilot-Setup.exe`).

## Architecture Overview

- **Electron Shell (`src/main.js`, `src/preload.js`)**:
  - Serves the production React bundle (`frontend-dist`) over a local loopback HTTP server (`127.0.0.1`) and proxies `/api/*` requests directly to the bundled Python FastAPI process (`ai-soc-backend.exe`) bound to `127.0.0.1` on an ephemeral free port.
  - Enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and strict navigation restrictions.
  - Encrypts sensitive credentials (`DATABASE_URL`, `GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`) using Windows DPAPI (`safeStorage`) under `%APPDATA%\AI SOC Copilot\soc-config.json` — secrets are never baked into the installer or frontend assets.
  - Supports background monitoring in the Windows System Tray when closing the window, plus full clean shutdown (`taskkill`) when quitting or uninstalling.

- **Local Computer Monitoring (`backend/app/services/`)**:
  - **Windows Event Logs (`windows_event_collector.py`)**: Polls `Security`, `System`, and `Application` channels via `wevtutil qe`, normalizes Windows Event IDs (`4625`, `4624`, `4688`, `4104`, `4672`, `4728`, `4732`, `4720`, `7045`), persists telemetry to PostgreSQL, and runs deterministic detection rules (`RULE_01`–`RULE_07`) + MITRE ATT&CK mapping. Handle least-privilege runs gracefully (`PERMISSION_REQUIRED` status on restricted Security channels without crashing).
  - **Local File & Directory Watcher (`local_log_watcher.py`)**: Persists user-selected local files/folders to `%APPDATA%\AI SOC Copilot\watched_paths.json` and tails newly appended log entries incrementally (with truncation/rotation detection) through the existing parser pipeline.
  - **Live ICMP Packet Monitoring (`icmp_monitor.py`)**: Reuses the existing Scapy + Npcap detector for local interface ICMP flood / DoS / DDoS inspection (`HOST_BASED` scope).

## Prerequisites for Building from Source

- Node.js 20+ & npm
- Python 3.11+ with `backend/requirements.txt` and `pyinstaller` installed
- [Npcap](https://npcap.com/#download) (with **WinPcap API-compatible mode**) recommended for live ICMP capture at runtime

## Build Steps

```powershell
# 1. Install Desktop App dependencies
cd "Desktop App"
npm install

# 2. Build React frontend & stage into Desktop App/resources/frontend-dist
npm run build:frontend

# 3. Package FastAPI backend with PyInstaller -> Desktop App/resources/backend/ai-soc-backend.exe
npm run build:backend

# 4. Generate Windows installer -> Desktop App/dist/AI-SOC-Copilot-Setup.exe
npm run build:installer
```

Or run the full pipeline:

```powershell
cd "Desktop App"
npm run build:all
```

## Configuration on First Launch

1. Launch **AI SOC Copilot** from the Desktop or Start Menu shortcut.
2. Click **API Config** (opens automatically if `DATABASE_URL` is not configured) to enter your Supabase/PostgreSQL `DATABASE_URL`, Google `GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, and `PROTECTED_TARGET_IPS`.
3. Credentials are encrypted via Windows DPAPI in `%APPDATA%\AI SOC Copilot\soc-config.json` and preserved across app upgrades and uninstalls.
4. For live local packet capture, install **Npcap** with **WinPcap API-compatible Mode** checked. The installer automatically checks for Npcap availability and links to `https://npcap.com/#download` if missing.
