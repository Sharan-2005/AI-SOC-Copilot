import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.windows_event_collector import (
    parse_windows_event_xml,
    WindowsEventCollectorService,
)
from app.services.local_log_watcher import LocalLogWatcherService

client = TestClient(app)


SAMPLE_WIN_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/>
    <EventID>4625</EventID>
    <Level>3</Level>
    <TimeCreated SystemTime='2026-12-01T10:15:30.123Z'/>
    <EventRecordID>9001</EventRecordID>
    <Computer>WORKSTATION-TEST</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>admin</Data>
    <Data Name='IpAddress'>203.0.113.55</Data>
    <Data Name='IpPort'>54123</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/>
    <EventID>4688</EventID>
    <Level>4</Level>
    <TimeCreated SystemTime='2026-12-01T10:15:35.000Z'/>
    <EventRecordID>9002</EventRecordID>
    <Computer>WORKSTATION-TEST</Computer>
  </System>
  <EventData>
    <Data Name='SubjectUserName'>analyst</Data>
    <Data Name='CommandLine'>powershell -enc SQBFAFgA</Data>
  </EventData>
</Event>"""


def test_parse_windows_event_xml_normalization():
    assert parse_windows_event_xml("", "Security") == []
    assert parse_windows_event_xml("<bad><xml", "Security") == []

    records = parse_windows_event_xml(SAMPLE_WIN_XML, "Security")
    assert len(records) == 2

    login_rec = records[0]
    assert login_rec["event_type"] == "failed_login"
    assert login_rec["source"] == "windows_security"
    assert login_rec["host"] == "WORKSTATION-TEST"
    assert login_rec["source_ip"] == "203.0.113.55"
    assert login_rec["source_port"] == 54123
    assert login_rec["_record_id"] == 9001

    proc_rec = records[1]
    assert proc_rec["event_type"] == "command_exec"
    assert "powershell -enc" in proc_rec["raw_data"]["command"]
    assert proc_rec["raw_data"]["user"] == "analyst"


def test_windows_event_collector_handles_permission_denied_gracefully():
    svc = WindowsEventCollectorService(poll_interval_seconds=60.0)

    def fake_query(channel: str, batch_limit: int) -> str:
        if channel == "Security":
            raise PermissionError("Access is denied.")
        if channel == "System":
            return SAMPLE_WIN_XML.split("</Event>")[0] + "</Event>"
        return ""

    with patch.object(svc, "_query_channel_xml", side_effect=fake_query):
        result = svc.collect_once(channels=["Security", "System", "Application"], batch_limit=5)

    assert result["events_collected"] == 1
    status = svc.get_status()
    assert status["channels"]["Security"]["status"] == "PERMISSION_REQUIRED"
    assert "Access" in status["channels"]["Security"]["last_error"] or "Administrator" in status["channels"]["Security"]["last_error"]
    assert status["channels"]["System"]["status"] == "ACTIVE"
    assert status["channels"]["System"]["collected"] == 1


def test_local_log_watcher_incremental_tailing_and_rotation(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        data_dir = tmp_path / "soc_data"
        monkeypatch.setattr(settings, "SOC_DATA_DIR", str(data_dir))

        log_file = tmp_path / "local_auth.log"
        log_file.write_text(
            "Dec  1 10:00:01 localhost sshd[1001]: Failed password for invalid user root from 198.51.100.77 port 44123 ssh2\n",
            encoding="utf-8",
        )

        watcher = LocalLogWatcherService(poll_interval_seconds=60.0)
        paths = watcher.add_path(str(log_file))
        assert str(log_file.resolve()) in paths

        # First scan ingests initial line
        res1 = watcher.scan_once()
        assert res1["files_tracked"] == 1
        assert res1["events_ingested"] == 1

        # Second scan with no appended bytes ingests 0
        res2 = watcher.scan_once()
        assert res2["events_ingested"] == 0

        # Append another line -> ingests 1
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write("Dec  1 10:01:02 localhost sshd[1002]: Accepted password for admin from 198.51.100.77 port 44124 ssh2\n")
        res3 = watcher.scan_once()
        assert res3["events_ingested"] == 1

        # Log rotation (truncate smaller) resets offset to 0
        log_file.write_text(
            "Dec  1 10:05:00 localhost sshd[1003]: Failed password for admin from 198.51.100.77 port 44125 ssh2\n",
            encoding="utf-8",
        )
        res4 = watcher.scan_once()
        assert res4["events_ingested"] == 1

        remaining = watcher.remove_path(str(log_file))
        assert remaining == []


def test_endpoint_api_routes(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        monkeypatch.setattr(settings, "SOC_DATA_DIR", str(tmp_path / "soc_data"))
        watch_file = tmp_path / "endpoint_sample.log"
        watch_file.write_text("Dec  1 10:00:01 host sudo: pam_unix session opened\n", encoding="utf-8")

        status_res = client.get("/api/endpoint/status")
        assert status_res.status_code == 200
        body = status_res.json()
        assert body["host"]["monitoring_scope"] == "LOCAL_ENDPOINT"
        assert "windows_events" in body
        assert "local_log_watcher" in body
        assert "icmp_monitor" in body

        bad_add = client.post("/api/endpoint/watched-paths", json={"path": str(tmp_path / "does_not_exist.log")})
        assert bad_add.status_code == 400

        good_add = client.post("/api/endpoint/watched-paths", json={"path": str(watch_file)})
        assert good_add.status_code == 200
        assert str(watch_file.resolve()) in good_add.json()["watched_paths"]

        del_res = client.delete("/api/endpoint/watched-paths", params={"path": str(watch_file)})
        assert del_res.status_code == 200
        assert str(watch_file.resolve()) not in del_res.json()["watched_paths"]
