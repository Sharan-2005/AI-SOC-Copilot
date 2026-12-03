import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional

from app.config import settings
from app.database.connection import SessionLocal
from app.models.event import Event
from app.ingestion.parser_registry import parse_and_normalize
from app.detection.detection_engine import run_detection

logger = logging.getLogger("services.local_log_watcher")

WATCHED_EXTENSIONS = {".log", ".txt", ".json", ".ndjson", ".csv", ".xml"}
MAX_TAIL_CHUNK_BYTES = 2 * 1024 * 1024  # 2 MB per poll increment


class LocalLogWatcherService:
    """
    Monitors user-selected local log files and directories for appended security telemetry.
    Tracks byte offsets across polls, parses additions with the universal Phase 1 pipeline,
    persists Events to PostgreSQL, and runs the deterministic detection engine.
    """

    def __init__(self, poll_interval_seconds: float = 5.0):
        self._lock = threading.RLock()
        self._running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.poll_interval_seconds = poll_interval_seconds

        self._watched_paths: List[str] = []
        self._file_offsets: Dict[str, int] = {}
        self._total_events_ingested = 0
        self._total_failed_records = 0
        self._alerts_triggered = 0
        self._last_scan_time: Optional[datetime] = None
        self._last_error: Optional[str] = None

        self._load_persisted_paths()

    def _config_file_path(self) -> Path:
        data_dir = Path(settings.SOC_DATA_DIR)
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "watched_paths.json"

    def _load_persisted_paths(self):
        try:
            cfg = self._config_file_path()
            if cfg.exists():
                raw = json.loads(cfg.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    self._watched_paths = [str(p) for p in raw if isinstance(p, str) and p.strip()]
        except Exception as exc:
            logger.debug(f"Could not load watched_paths.json: {exc}")

    def _save_persisted_paths(self):
        try:
            cfg = self._config_file_path()
            cfg.write_text(json.dumps(self._watched_paths, indent=2), encoding="utf-8")
        except Exception as exc:
            logger.warning(f"Failed persisting watched_paths.json: {exc}")

    def list_paths(self) -> List[str]:
        with self._lock:
            return list(self._watched_paths)

    def add_path(self, path_str: str) -> List[str]:
        clean = (path_str or "").strip()
        if not clean:
            raise ValueError("Path cannot be empty.")
        resolved = str(Path(clean).expanduser().resolve())
        if not os.path.exists(resolved):
            raise ValueError(f"Path does not exist: '{clean}'")
        with self._lock:
            if resolved not in self._watched_paths:
                self._watched_paths.append(resolved)
                self._save_persisted_paths()
            return list(self._watched_paths)

    def remove_path(self, path_str: str) -> List[str]:
        clean = (path_str or "").strip()
        resolved = str(Path(clean).expanduser().resolve()) if clean else ""
        with self._lock:
            self._watched_paths = [
                p for p in self._watched_paths if p != clean and p != resolved
            ]
            self._save_persisted_paths()
            return list(self._watched_paths)

    def _discover_files(self) -> List[Path]:
        discovered: List[Path] = []
        with self._lock:
            paths = list(self._watched_paths)
        for p_str in paths:
            p = Path(p_str)
            if not p.exists():
                continue
            if p.is_file():
                if p.suffix.lower() in WATCHED_EXTENSIONS:
                    discovered.append(p)
            elif p.is_dir():
                try:
                    for item in p.iterdir():
                        if item.is_file() and item.suffix.lower() in WATCHED_EXTENSIONS:
                            discovered.append(item)
                except PermissionError:
                    continue
        return discovered

    def start(self) -> Dict[str, Any]:
        with self._lock:
            if self._running:
                return self.get_status()
            self._stop_event.clear()
            self._running = True
            self._last_error = None
            self._thread = threading.Thread(
                target=self._watch_loop,
                name="LocalLogWatcherWorker",
                daemon=True,
            )
            self._thread.start()
            logger.info("Local log watcher started.")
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
        logger.info("Local log watcher stopped.")
        return self.get_status()

    def _watch_loop(self):
        while not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception as exc:
                with self._lock:
                    self._last_error = str(exc)
                logger.warning(f"Local log watcher cycle error: {exc}")
            self._stop_event.wait(self.poll_interval_seconds)

    def scan_once(self) -> Dict[str, Any]:
        """
        Reads newly appended content from all tracked local log files,
        normalizes records, persists to PostgreSQL, and triggers detection.
        """
        files = self._discover_files()
        total_parsed = 0
        total_failed = 0
        total_alerts = 0

        for fpath in files:
            key = str(fpath)
            try:
                size = fpath.stat().st_size
                with self._lock:
                    offset = self._file_offsets.get(key)
                    if offset is None:
                        # On initial discovery, read up to last 64 KB so recent entries are captured immediately
                        offset = max(0, size - 65536)
                    elif size < offset:
                        # Log rotated or truncated
                        offset = 0

                if size <= offset:
                    with self._lock:
                        self._file_offsets[key] = size
                    continue

                read_len = min(size - offset, MAX_TAIL_CHUNK_BYTES)
                with open(fpath, "rb") as fh:
                    fh.seek(offset)
                    chunk_bytes = fh.read(read_len)
                new_offset = offset + len(chunk_bytes)

                with self._lock:
                    self._file_offsets[key] = new_offset

                text = chunk_bytes.decode("utf-8", errors="replace").strip()
                if not text:
                    continue

                norm_events, _fmt, _total, _parsed, failed = parse_and_normalize(fpath.name, text)
                total_failed += failed

                if norm_events:
                    db = None
                    try:
                        db = SessionLocal()
                        ev_objs: List[Event] = []
                        for item in norm_events:
                            item["source"] = f"local_{item.get('source', 'log')}"
                            ev = Event(**item)
                            db.add(ev)
                            ev_objs.append(ev)
                        db.commit()
                        for ev in ev_objs:
                            db.refresh(ev)
                        total_parsed += len(ev_objs)

                        alerts, _ = run_detection(ev_objs, db)
                        total_alerts += len(alerts)
                    except Exception as exc:
                        logger.warning(f"DB error ingesting watched file {fpath}: {exc}")
                        if db:
                            db.rollback()
                    finally:
                        if db:
                            db.close()
            except Exception as exc:
                with self._lock:
                    self._last_error = f"Error reading {fpath.name}: {exc}"

        with self._lock:
            self._total_events_ingested += total_parsed
            self._total_failed_records += total_failed
            self._alerts_triggered += total_alerts
            self._last_scan_time = datetime.now(timezone.utc)

        return {
            "files_tracked": len(files),
            "events_ingested": total_parsed,
            "failed_records": total_failed,
            "alerts_created": total_alerts,
        }

    def get_status(self) -> Dict[str, Any]:
        files = self._discover_files()
        with self._lock:
            return {
                "is_running": self._running,
                "status": "ACTIVE" if self._running else "STOPPED",
                "watched_paths": list(self._watched_paths),
                "files_tracked": len(files),
                "tracked_files_preview": [str(f) for f in files[:20]],
                "total_events_ingested": self._total_events_ingested,
                "total_failed_records": self._total_failed_records,
                "alerts_triggered": self._alerts_triggered,
                "last_scan_time": self._last_scan_time.isoformat() if self._last_scan_time else None,
                "last_error": self._last_error,
            }


local_log_watcher = LocalLogWatcherService()
