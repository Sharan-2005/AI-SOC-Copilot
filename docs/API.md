# AI SOC Copilot – REST API Reference

Base URL: `http://127.0.0.1:8000`
Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

---

## 1. System Health & Maintenance

- `GET /api/health?probe=false`: Returns Backend, Supabase PostgreSQL (with latency), Google Gemini AI, VirusTotal, Detection Engine (7 rules), and Live ICMP Capture health (`ONLINE`, `OFFLINE`, `NOT CONFIGURED`, `RATE LIMITED`, `DEGRADED`). Set `probe=true` to trigger live external API probes.
- `DELETE /api/system/clear-data`: Clears operational records (`ai_analyses`, `incident_alerts`, `alerts`, `incidents`, `events`, `threat_intelligence`, `audit_logs`) while preserving `users` and `mitre_techniques`.

---

## 2. Log Ingestion & Normalization

- `POST /api/logs/upload`: Multipart file upload supporting `.log`, `.txt`, `.json`, `.ndjson`, `.csv`, `.xml` (including Linux Auth/Syslog, Apache, Nginx, Suricata EVE, Wazuh, Zeek TSV/JSON). Returns `total_records`, `parsed_records`, `failed_records`, `alerts_created`, `incidents_created`.
- `POST /api/ingest/event`: Ingest single unstructured/canonical JSON event.
- `POST /api/ingest/suricata`: Ingest Suricata EVE JSON record(s).
- `POST /api/ingest/wazuh`: Ingest Wazuh JSON alert(s).
- `POST /api/ingest/zeek`: Ingest Zeek JSON record(s).

---

## 3. Events, Alerts & Incidents

- `GET /api/events`, `GET /api/events/{id}`, `POST /api/events`
- `GET /api/alerts`, `GET /api/alerts/{id}`, `POST /api/alerts`, `PATCH /api/alerts/{id}`, `DELETE /api/alerts/{id}`
- `GET /api/incidents`, `GET /api/incidents/{id}`, `POST /api/incidents`, `PATCH /api/incidents/{id}`
- `GET /api/dashboard/stats`: Aggregated metrics, severity distribution, top source IPs, and numeric alert timeline.

---

## 4. Detection Rules & MITRE ATT&CK

- `GET /api/mitre/rules`: Authoritative registry of `RULE_01` through `RULE_07` with detection conditions, sources, severities, and verified MITRE mappings.
- `GET /api/mitre/techniques`, `GET /api/mitre/techniques/{technique_id}`

---

## 5. AI Copilot (Google Gemini)

- `GET /api/ai/status?probe=false`: Gemini availability status and active model.
- `POST /api/ai/analyze-alert/{alert_id}?refresh=false`: Evidence-grounded alert analysis persisted to `ai_analyses` (returns deterministic fallback when Gemini is unavailable).
- `GET /api/ai/alert-analysis/{alert_id}`
- `POST /api/ai/analyze-incident/{incident_id}?refresh=false`: Incident timeline synthesis & kill-chain analysis.
- `GET /api/ai/incident-analysis/{incident_id}`
- `POST /api/ai/summarize-incident/{incident_id}`
- `POST /api/ai/chat`: Natural-language SOC query grounded in database evidence (`{ "message": "...", "context": { "alert_id": 1 } }`).

---

## 6. Threat Intelligence (VirusTotal & AbuseIPDB)

- `GET /api/threat-intel/status?probe=false`
- `GET /api/threat-intel/ip/{ip}?refresh=false`: IP reputation lookup with private/loopback IP protection and PostgreSQL caching.
- `GET /api/threat-intel/domain/{domain}?refresh=false`
- `GET /api/threat-intel/hash/{file_hash}?refresh=false`

---

## 7. Live ICMP Monitoring (Phase 5)

- `GET /api/icmp/status`, `GET /api/icmp/stats`, `GET /api/icmp/events`, `GET /api/icmp/simulation-events`
- `GET /api/icmp/targets`, `PUT /api/icmp/targets`
- `GET /api/icmp/interfaces`, `GET /api/icmp/active-interface`, `GET /api/icmp/driver-status`
- `POST /api/icmp/start`, `POST /api/icmp/stop`, `POST /api/icmp/reset`
- `POST /api/icmp/simulate`: Isolated local test simulation (`normal`, `suspicious`, `dos`, `ddos`).
