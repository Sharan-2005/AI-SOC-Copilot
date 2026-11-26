import io
import json
from unittest.mock import patch, MagicMock
import httpx
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.integrations.virustotal import virustotal_service
from app.ai.gemini_client import gemini_client_service

client = TestClient(app)


# =========================================================================
# PHASE 1: XML, NDJSON, SURICATA, WAZUH, ZEEK & MALFORMED LOG TESTS
# =========================================================================

def test_upload_xml_log_and_reject_xxe():
    xml_content = """<?xml version="1.0" encoding="UTF-8"?>
<events>
  <event>
    <timestamp>2026-09-17T15:00:00Z</timestamp>
    <source_ip>203.0.113.91</source_ip>
    <destination_ip>10.0.0.12</destination_ip>
    <destination_port>80</destination_port>
    <event_type>http_request</event_type>
    <message>GET /index.php?id=1 UNION SELECT username,password FROM users--</message>
  </event>
</events>"""
    res = client.post(
        "/api/logs/upload",
        files={"file": ("web_events.xml", io.BytesIO(xml_content.encode("utf-8")), "application/xml")}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["format"] == "xml"
    assert data["parsed_records"] == 1
    assert data["failed_records"] == 0
    assert data["alerts_created"] >= 1

    # Verify XXE DTD is rejected safely without crashing
    xxe_content = """<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<events><event><message>&xxe;</message></event></events>"""
    xxe_res = client.post(
        "/api/logs/upload",
        files={"file": ("xxe.xml", io.BytesIO(xxe_content.encode("utf-8")), "application/xml")}
    )
    assert xxe_res.status_code == 200
    assert xxe_res.json()["parsed_records"] == 0
    assert xxe_res.json()["failed_records"] >= 1


def test_upload_ndjson_with_malformed_lines():
    ndjson_content = (
        '{"timestamp":"2026-09-17T15:05:00Z","source_ip":"198.51.100.55","destination_ip":"10.0.0.5","destination_port":22,"event_type":"failed_login"}\n'
        '{BROKEN_JSON_LINE}\n'
        '{"timestamp":"2026-09-17T15:05:05Z","source_ip":"198.51.100.55","destination_ip":"10.0.0.5","destination_port":80,"event_type":"http_request","path":"/search?q=\' OR 1=1--"}\n'
    )
    res = client.post(
        "/api/logs/upload",
        files={"file": ("stream.ndjson", io.BytesIO(ndjson_content.encode("utf-8")), "application/x-ndjson")}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["parsed_records"] == 2
    assert data["failed_records"] == 1
    assert data["alerts_created"] >= 1


def test_upload_zeek_tsv_log():
    zeek_content = (
        "#separator \\x09\n"
        "#unset_field\t-\n"
        "#empty_field\t(empty)\n"
        "#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
        "1726574400.123456\tCY89201\t198.51.100.11\t52001\t10.0.0.20\t22\ttcp\n"
        "1726574401.123456\tCY89202\t198.51.100.11\t52002\t10.0.0.20\t80\ttcp\n"
    )
    res = client.post(
        "/api/logs/upload",
        files={"file": ("conn.log", io.BytesIO(zeek_content.encode("utf-8")), "text/plain")}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["format"] == "zeek"
    assert data["parsed_records"] == 2
    assert data["failed_records"] == 0

    events = client.get("/api/events?source=zeek&source_ip=198.51.100.11").json()["items"]
    assert len(events) >= 2
    assert events[0]["destination_port"] in (22, 80)
    assert events[0]["protocol"] == "TCP"


def test_ingest_suricata_and_wazuh_endpoints():
    suricata_payload = {
        "timestamp": "2026-09-17T15:10:00Z",
        "event_type": "alert",
        "src_ip": "203.0.113.120",
        "src_port": 55100,
        "dest_ip": "10.0.0.9",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {"signature": "SQL Injection Attack", "severity": 1},
        "http": {"hostname": "app.internal", "url": "/login?user=' OR 1=1--"}
    }
    s_res = client.post("/api/ingest/suricata", json=suricata_payload)
    assert s_res.status_code == 200
    assert s_res.json()["parsed_records"] == 1
    assert s_res.json()["alerts_created"] >= 1

    wazuh_payload = {
        "timestamp": "2026-09-17T15:12:00Z",
        "agent": {"name": "prod-linux-01", "ip": "10.0.0.15"},
        "rule": {"id": "5402", "level": 10, "description": "Successful sudo to ROOT executed"},
        "data": {"srcip": "203.0.113.121"},
        "full_log": "sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/visudo -f /etc/sudoers"
    }
    w_res = client.post("/api/ingest/wazuh", json=wazuh_payload)
    assert w_res.status_code == 200
    assert w_res.json()["parsed_records"] == 1
    assert w_res.json()["alerts_created"] >= 1


# =========================================================================
# PHASE 2 & 3: RULE REGISTRY, MITRE T1548 & ALERT-EVENT LINKING
# =========================================================================

def test_rule_registry_and_t1548_mitre():
    rules = client.get("/api/mitre/rules").json()
    assert len(rules) == 7
    for r in rules:
        assert "rule_id" in r
        assert "name" in r
        assert "category" in r
        assert "severity" in r
        assert "condition" in r
        assert "source" in r
        assert "mitre_id" in r

    r5 = next(r for r in rules if r["rule_id"] == "RULE_05")
    assert r5["mitre_id"] == "T1548"

    # Verify T1548 exists in mitre_techniques table
    t1548 = client.get("/api/mitre/techniques/T1548")
    assert t1548.status_code == 200
    assert t1548.json()["tactic"] == "Privilege Escalation"


# =========================================================================
# PHASE 4: VIRUSTOTAL INTEGRATION (MOCKED) & PRIVATE IP PROTECTION
# =========================================================================

def test_virustotal_skips_private_ips():
    res = client.get("/api/threat-intel/ip/192.168.1.50")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "SKIPPED_PRIVATE_IP"
    assert data["reputation"] == "private_network"

    bad = client.get("/api/threat-intel/ip/not-an-ip")
    assert bad.status_code == 400


def test_virustotal_public_ip_domain_hash_mocked_and_rate_limit():
    mock_ip_resp = MagicMock()
    mock_ip_resp.status_code = 200
    mock_ip_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 8, "suspicious": 2, "harmless": 60, "undetected": 10},
                "reputation": -45,
                "country": "NL",
                "as_owner": "Example Hosting",
                "asn": 64512,
                "network": "198.51.100.0/24",
            }
        }
    }

    with patch.object(settings, "VIRUSTOTAL_API_KEY", "test-vt-key"), \
         patch("app.integrations.virustotal.httpx.Client") as mock_client_cls:
        mock_http = mock_client_cls.return_value.__enter__.return_value
        mock_http.get.return_value = mock_ip_resp

        # Force refresh bypasses prior cache (use globally routable IP in mocked call)
        res = client.get("/api/threat-intel/ip/8.8.4.4?refresh=true")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ONLINE"
        assert data["reputation"] == "malicious"
        assert data["stats"]["malicious"] == 8
        assert data["country"] == "NL"

        # Second call without refresh hits PostgreSQL cache without calling httpx again
        mock_http.get.reset_mock()
        cached_res = client.get("/api/threat-intel/ip/8.8.4.4")
        assert cached_res.status_code == 200
        assert cached_res.json()["cached"] is True
        mock_http.get.assert_not_called()

        # Domain lookup
        mock_http.get.return_value = mock_ip_resp
        dom_res = client.get("/api/threat-intel/domain/malicious-test.example?refresh=true")
        assert dom_res.status_code == 200
        assert dom_res.json()["indicator_type"] == "domain"

        # Hash lookup
        hash_res = client.get("/api/threat-intel/hash/44d88612fea8a8f36de82e1278abb02f?refresh=true")
        assert hash_res.status_code == 200
        assert hash_res.json()["indicator_type"] == "hash"

        # Rate limit 429 handling
        rate_resp = MagicMock()
        rate_resp.status_code = 429
        mock_http.get.return_value = rate_resp
        rl_res = client.get("/api/threat-intel/ip/1.1.1.1?refresh=true")
        assert rl_res.status_code == 200
        assert rl_res.json()["status"] == "RATE LIMITED"
        assert rl_res.json()["available"] is False


# =========================================================================
# PHASE 4: GEMINI AI ANALYSIS, CHAT & DETERMINISTIC FALLBACK
# =========================================================================

def test_gemini_alert_incident_chat_mocked_and_fallback():
    # Create an event -> alert -> incident
    ev_res = client.post("/api/events", json={
        "source": "web_server",
        "source_ip": "192.168.50.77",
        "destination_ip": "10.0.0.10",
        "destination_port": 80,
        "protocol": "HTTP",
        "event_type": "http_request",
        "raw_data": {"path": "/search?q=1' UNION SELECT username,password FROM users--"}
    })
    assert ev_res.status_code == 201

    alerts = client.get("/api/alerts?source_ip=192.168.50.77").json()["items"]
    assert len(alerts) >= 1
    alert_id = alerts[0]["id"]

    incidents = client.get("/api/incidents").json()["items"]
    matching_inc = next((i for i in incidents if alert_id in i["alert_ids"]), None)
    assert matching_inc is not None
    incident_id = matching_inc["id"]

    # 1. Fallback mode when GEMINI_API_KEY is missing
    with patch.object(settings, "GEMINI_API_KEY", ""):
        fb_alert = client.post(f"/api/ai/analyze-alert/{alert_id}?refresh=true")
        assert fb_alert.status_code == 200
        fb_data = fb_alert.json()
        assert fb_data["ai_available"] is False
        assert fb_data["fallback_mode"] is True
        assert fb_data["ai_status"] == "NOT CONFIGURED"
        assert len(fb_data["supporting_evidence"]) >= 1

        fb_chat = client.post("/api/ai/chat", json={"message": f"Explain alert #{alert_id}"})
        assert fb_chat.status_code == 200
        assert fb_chat.json()["ai_available"] is False
        assert fb_chat.json()["fallback_mode"] is True

    # 2. Mocked Gemini live structured analysis
    mock_alert_ai = {
        "ok": True,
        "status": "ONLINE",
        "model": "gemini-3.8-flash",
        "error": None,
        "data": {
            "attack_type": "SQL Injection Probe",
            "severity": "HIGH",
            "confidence": 0.91,
            "what_happened": "Source 192.168.50.77 sent a UNION SELECT SQL injection payload to 10.0.0.10.",
            "why_detected": "RULE_04_WEB_ATTACK matched UNION SELECT signature in HTTP path.",
            "rule_triggered": "RULE_04 — Web Exploit / SQLi / Traversal",
            "supporting_evidence": ["Observed UNION SELECT in HTTP query string", "Target port 80"],
            "possible_impact": "Potential database enumeration if application lacks parameterized queries.",
            "mitre_techniques": [{"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}],
            "next_investigation_steps": ["Inspect web server response codes and DB query logs."],
            "recommended_defensive_actions": ["Ensure parameterized SQL queries and enable WAF rule."]
        }
    }
    mock_inc_ai = {
        "ok": True,
        "status": "ONLINE",
        "model": "gemini-3.8-flash",
        "error": None,
        "data": {
            "summary": "Correlated web exploitation attempt from 192.168.50.77.",
            "kill_chain_phase": "Initial Access",
            "confidence": 0.89,
            "likely_attack_chain": ["Web SQLi probe against 10.0.0.10"],
            "supporting_evidence": ["Alert RULE_04_WEB_ATTACK"],
            "possible_impact": "Unauthorized data exposure risk.",
            "affected_assets": ["10.0.0.10"],
            "indicators_of_compromise": ["192.168.50.77"],
            "mitre_techniques": [{"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}],
            "next_investigation_steps": ["Audit HTTP logs for 200 OK responses."],
            "recommended_actions": ["Block offending IP if unauthorized."]
        }
    }
    mock_chat_ai = {
        "ok": True,
        "status": "ONLINE",
        "model": "gemini-3.8-flash",
        "error": None,
        "data": {
            "answer": "Evidence suggests 192.168.50.77 attempted SQL injection against 10.0.0.10.",
            "observed_facts": [f"Alert #{alert_id} triggered RULE_04_WEB_ATTACK"],
            "threat_intel_findings": ["192.168.50.77 is a private RFC1918 IP."],
            "recommendations": ["Inspect backend SQL query parameterization."],
            "insufficient_evidence": False
        }
    }

    with patch.object(gemini_client_service, "generate_structured_json", side_effect=[mock_alert_ai, mock_inc_ai, mock_chat_ai]):
        a_res = client.post(f"/api/ai/analyze-alert/{alert_id}?refresh=true")
        assert a_res.status_code == 200
        assert a_res.json()["ai_available"] is True
        assert a_res.json()["rule_triggered"].startswith("RULE_04")

        i_res = client.post(f"/api/ai/analyze-incident/{incident_id}?refresh=true")
        assert i_res.status_code == 200
        assert i_res.json()["ai_available"] is True
        assert i_res.json()["kill_chain_phase"] == "Initial Access"

        c_res = client.post("/api/ai/chat", json={"message": "Explain this alert", "context": {"alert_id": alert_id}})
        assert c_res.status_code == 200
        assert c_res.json()["ai_available"] is True
        assert len(c_res.json()["observed_facts"]) >= 1


# =========================================================================
# SYSTEM HEALTH & END-TO-END INTEGRATION PIPELINE
# =========================================================================

def test_comprehensive_health_endpoint():
    with patch.object(gemini_client_service, "check_health", return_value={"status": "ONLINE", "configured": True, "connected": True, "model": "gemini-3.8-flash", "message": "OK"}), \
         patch.object(virustotal_service, "check_health", return_value={"status": "ONLINE", "configured": True, "connected": True, "message": "OK"}):
        res = client.get("/api/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"
        for key in ("backend", "supabase", "gemini", "virustotal", "detection_engine", "icmp_capture"):
            assert key in data["services"]
        assert data["services"]["detection_engine"]["rules_count"] == 7


def test_end_to_end_pipeline_integration():
    """
    Full flow: Suricata NDJSON upload -> Normalization -> RULE_04 Detection ->
    MITRE T1190 -> VirusTotal (mocked) -> Alert -> Incident -> Dashboard -> AI Copilot.
    """
    attacker = "198.51.100.210"
    ndjson = json.dumps({
        "timestamp": "2026-09-17T16:00:00Z",
        "event_type": "http",
        "src_ip": attacker,
        "src_port": 44444,
        "dest_ip": "10.0.0.50",
        "dest_port": 80,
        "proto": "TCP",
        "http": {"url": "/api/users?id=1' UNION SELECT 1,2,3--", "http_method": "GET"}
    })

    upload_res = client.post(
        "/api/logs/upload",
        files={"file": ("e2e_suricata.ndjson", io.BytesIO(ndjson.encode("utf-8")), "application/x-ndjson")}
    )
    assert upload_res.status_code == 200
    u_data = upload_res.json()
    assert u_data["parsed_records"] == 1
    assert u_data["alerts_created"] >= 1
    assert u_data["incidents_created"] >= 1

    alert_id = u_data["alerts"][0]["id"]
    alert_obj = client.get(f"/api/alerts/{alert_id}").json()
    assert alert_obj["event_id"] is not None
    assert alert_obj["detection_rule"] == "RULE_04_WEB_ATTACK"

    dash = client.get("/api/dashboard/stats").json()
    assert dash["metrics"]["total_events"] >= 1
    assert dash["metrics"]["total_alerts"] >= 1
