import logging
import platform
import subprocess
import threading
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from app.database.connection import SessionLocal
from app.models.event import Event
from app.detection.detection_engine import run_detection
from app.ingestion.normalizer import parse_iso_or_flexible_timestamp

logger = logging.getLogger("services.windows_events")

WINDOWS_CHANNELS = ("Security", "System", "Application")


def _level_to_severity(level_str: Optional[str]) -> str:
    lvl = str(level_str or "4").strip()
    if lvl == "1":
        return "CRITICAL"
    if lvl == "2":
        return "HIGH"
    if lvl == "3":
        return "MEDIUM"
    return "LOW"


def parse_windows_event_xml(xml_text: str, channel: str) -> List[Dict[str, Any]]:
    """
    Parses XML output from Windows `wevtutil qe /f:xml` into normalized event dicts
    compatible with the canonical `Event` model and deterministic detection engine.
    """
    clean = (xml_text or "").strip()
    if not clean:
        return []

    # Wrap multiple <Event> elements in a synthetic root for ElementTree
    wrapped = f"<Events>{clean}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        logger.debug(f"Failed parsing Windows Event XML for {channel}: {exc}")
        return []

    records: List[Dict[str, Any]] = []
    for ev_elem in root:
        if not ev_elem.tag.endswith("Event"):
            continue

        # Strip XML namespace cleanly
        def _find(parent, name):
            for child in parent:
                if child.tag.split("}")[-1] == name:
                    return child
            return None

        system_el = _find(ev_elem, "System")
        if system_el is None:
            continue

        event_id_el = _find(system_el, "EventID")
        record_id_el = _find(system_el, "EventRecordID")
        time_el = _find(system_el, "TimeCreated")
        comp_el = _find(system_el, "Computer")
        prov_el = _find(system_el, "Provider")
        level_el = _find(system_el, "Level")

        try:
            event_id = int(event_id_el.text.strip()) if event_id_el is not None and event_id_el.text else 0
        except ValueError:
            event_id = 0

        try:
            record_id = int(record_id_el.text.strip()) if record_id_el is not None and record_id_el.text else 0
        except ValueError:
            record_id = 0

        ts_raw = time_el.attrib.get("SystemTime") if time_el is not None else None
        timestamp = parse_iso_or_flexible_timestamp(ts_raw)
        host = comp_el.text.strip() if comp_el is not None and comp_el.text else platform.node()
        provider = prov_el.attrib.get("Name", "") if prov_el is not None else ""
        severity = _level_to_severity(level_el.text if level_el is not None else None)

        event_data: Dict[str, Any] = {}
        data_el = _find(ev_elem, "EventData")
        if data_el is not None:
            for idx, d in enumerate(data_el):
                d_name = d.attrib.get("Name") or f"field_{idx}"
                if d.text is not None:
                    event_data[d_name] = d.text.strip()

        source_ip = (
            event_data.get("IpAddress")
            or event_data.get("SourceAddress")
            or event_data.get("ClientAddress")
            or None
        )
        if source_ip in ("-", "::1", ""):
            source_ip = "127.0.0.1" if source_ip == "::1" else None

        source_port = None
        raw_port = event_data.get("IpPort") or event_data.get("SourcePort")
        if raw_port and str(raw_port).isdigit():
            p = int(raw_port)
            if 1 <= p <= 65535:
                source_port = p

        # Classify Windows Event IDs into canonical SOC event types
        if event_id == 4625:
            event_type = "failed_login"
        elif event_id == 4624:
            event_type = "successful_login"
        elif event_id in (4688, 4104):
            event_type = "command_exec"
        elif event_id in (4672, 4728, 4732, 4720):
            event_type = "privilege_change"
        elif event_id == 7045:
            event_type = "service_install"
        else:
            event_type = f"windows_{channel.lower()}_event"

        raw_payload = {
            "channel": channel,
            "event_id": event_id,
            "record_id": record_id,
            "provider": provider,
            "normalized_severity": severity,
            "event_data": event_data,
        }
        # Surface command lines directly so RULE_03 / RULE_05 regex inspectors match cleanly
        cmd_line = event_data.get("CommandLine") or event_data.get("ScriptBlockText") or event_data.get("NewProcessName")
        if cmd_line:
            raw_payload["command"] = cmd_line
        target_user = event_data.get("TargetUserName") or event_data.get("SubjectUserName")
        if target_user:
            raw_payload["user"] = target_user

        records.append({
            "timestamp": timestamp,
            "source": f"windows_{channel.lower()}",
            "host": host,
            "source_ip": source_ip,
            "destination_ip": "127.0.0.1" if source_ip else None,
            "source_port": source_port,
            "destination_port": None,
            "protocol": "WINDOWS_EVT",
            "event_type": event_type,
            "raw_data": raw_payload,
            "_record_id": record_id,
        })

    return records


class WindowsEventCollectorService:
    """
    Collects Windows Security, System, and Application Event Logs on Windows hosts,
    normalizes them into canonical Event rows in PostgreSQL, and runs the existing
    deterministic detection & incident correlation pipeline.
    """

    def __init__(self, poll_interval_seconds: float = 12.0):
        self._lock = threading.RLock()
        self._running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.poll_interval_seconds = poll_interval_seconds

        self._last_record_ids: Dict[str, int] = {}
        self._channel_status: Dict[str, Dict[str, Any]] = {
            ch: {"status": "STANDBY", "collected": 0, "last_error": None}
            for ch in WINDOWS_CHANNELS
        }
        self._total_collected = 0
        self._alerts_triggered = 0
        self._last_poll_time: Optional[datetime] = None
        self._recent_events: List[Dict[str, Any]] = []

    @property
    def is_windows(self) -> bool:
        return platform.system().lower() == "windows"

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self, channels: Optional[List[str]] = None) -> Dict[str, Any]:
        if not self.is_windows:
            raise RuntimeError("Windows Event Log collection is only available on Windows hosts.")
        with self._lock:
            if self._running:
                return self.get_status()
            self._stop_event.clear()
            self._running = True
            target_channels = [c for c in (channels or list(WINDOWS_CHANNELS)) if c in WINDOWS_CHANNELS]
            self._thread = threading.Thread(
                target=self._poll_loop,
                args=(target_channels or list(WINDOWS_CHANNELS),),
                name="WindowsEventCollectorWorker",
                daemon=True,
            )
            self._thread.start()
            logger.info("Windows Event Log collector started.")
        return self.get_status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            if not self._running:
                return self.get_status()
            self._running = False
            self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None
        logger.info("Windows Event Log collector stopped.")
        return self.get_status()

    def _poll_loop(self, channels: List[str]):
        while not self._stop_event.is_set():
            try:
                self.collect_once(channels=channels, batch_limit=15)
            except Exception as exc:
                logger.warning(f"Windows Event poll error: {exc}")
            self._stop_event.wait(self.poll_interval_seconds)

    def _query_channel_xml(self, channel: str, batch_limit: int) -> str:
        last_id = self._last_record_ids.get(channel)
        cmd = ["wevtutil", "qe", channel, f"/c:{batch_limit}", "/rd:true", "/f:xml"]
        if last_id is not None:
            cmd.extend(["/q:" + f"*[System[EventRecordID > {last_id}]]"])

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=creation_flags,
        )
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or "wevtutil query failed").strip()
            raise PermissionError(err_msg)
        return proc.stdout

    def collect_once(
        self,
        channels: Optional[List[str]] = None,
        batch_limit: int = 15,
    ) -> Dict[str, Any]:
        if not self.is_windows:
            return {
                "status": "UNAVAILABLE_NON_WINDOWS",
                "events_collected": 0,
                "alerts_created": 0,
            }

        target_channels = [c for c in (channels or list(WINDOWS_CHANNELS)) if c in WINDOWS_CHANNELS]
        collected_records: List[Dict[str, Any]] = []

        for ch in target_channels:
            try:
                xml_out = self._query_channel_xml(ch, batch_limit)
                parsed = parse_windows_event_xml(xml_out, ch)
                if parsed:
                    max_rid = max(r.get("_record_id", 0) for r in parsed)
                    with self._lock:
                        prev_rid = self._last_record_ids.get(ch, 0)
                        if max_rid > prev_rid:
                            self._last_record_ids[ch] = max_rid
                with self._lock:
                    self._channel_status[ch]["status"] = "ACTIVE"
                    self._channel_status[ch]["last_error"] = None
                    self._channel_status[ch]["collected"] += len(parsed)
                collected_records.extend(parsed)
            except PermissionError as exc:
                err_str = str(exc)
                is_perm = "access is denied" in err_str.lower() or "privilege" in err_str.lower()
                with self._lock:
                    self._channel_status[ch]["status"] = "PERMISSION_REQUIRED" if is_perm else "ERROR"
                    self._channel_status[ch]["last_error"] = (
                        f"{ch} Event Log requires Administrator or Event Log Readers privileges."
                        if is_perm else err_str
                    )
            except Exception as exc:
                with self._lock:
                    self._channel_status[ch]["status"] = "ERROR"
                    self._channel_status[ch]["last_error"] = str(exc)

        persisted_count = 0
        alerts_created = 0
        if collected_records:
            db = None
            try:
                db = SessionLocal()
                ev_objs: List[Event] = []
                for rec in collected_records:
                    rec_clean = {k: v for k, v in rec.items() if k != "_record_id"}
                    ev = Event(**rec_clean)
                    db.add(ev)
                    ev_objs.append(ev)
                db.commit()
                for ev in ev_objs:
                    db.refresh(ev)
                persisted_count = len(ev_objs)

                alerts, _ = run_detection(ev_objs, db)
                alerts_created = len(alerts)

                with self._lock:
                    self._total_collected += persisted_count
                    self._alerts_triggered += alerts_created
                    for ev in ev_objs[-10:]:
                        self._recent_events.append({
                            "id": ev.id,
                            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                            "source": ev.source,
                            "host": ev.host,
                            "event_type": ev.event_type,
                            "source_ip": ev.source_ip,
                            "event_id": (ev.raw_data or {}).get("event_id"),
                            "severity": (ev.raw_data or {}).get("normalized_severity", "LOW"),
                        })
                    self._recent_events = self._recent_events[-30:]
            except Exception as exc:
                logger.warning(f"Failed persisting Windows events: {exc}")
                if db:
                    db.rollback()
            finally:
                if db:
                    db.close()

        with self._lock:
            self._last_poll_time = datetime.now(timezone.utc)

        return {
            "status": "OK",
            "events_collected": persisted_count,
            "alerts_created": alerts_created,
            "channels": self._channel_status,
        }

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "supported": self.is_windows,
                "is_running": self._running,
                "status": (
                    "UNAVAILABLE_NON_WINDOWS"
                    if not self.is_windows
                    else ("ACTIVE" if self._running else "STOPPED")
                ),
                "total_collected": self._total_collected,
                "alerts_triggered": self._alerts_triggered,
                "last_poll_time": self._last_poll_time.isoformat() if self._last_poll_time else None,
                "channels": {k: dict(v) for k, v in self._channel_status.items()},
                "recent_events": list(self._recent_events),
            }


windows_event_collector = WindowsEventCollectorService()
