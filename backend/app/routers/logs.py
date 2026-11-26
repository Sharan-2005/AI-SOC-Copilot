import logging
import os
from typing import Dict, Any, List, Tuple
from fastapi import APIRouter, Depends, UploadFile, File, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import insert

from app.database.connection import get_db
from app.models.event import Event
from app.ingestion.parser_registry import parse_and_normalize
from app.detection.detection_engine import run_detection

logger = logging.getLogger("routers.logs")

router = APIRouter(prefix="/api/logs", tags=["Log Ingestion"])

ALLOWED_EXTENSIONS = {".log", ".txt", ".json", ".ndjson", ".csv", ".xml"}
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB safety cap


def bulk_insert_events(events_data: List[Dict[str, Any]], db: Session) -> Tuple[List[Event], int]:
    """
    Inserts normalized events into Supabase PostgreSQL efficiently in chunks,
    returning persisted Event ORM objects (with assigned IDs) and failed count.
    """
    if not events_data:
        return [], 0

    CHUNK_SIZE = 500
    persisted_events: List[Event] = []
    failed = 0

    for i in range(0, len(events_data), CHUNK_SIZE):
        chunk = events_data[i : i + CHUNK_SIZE]
        try:
            rows = db.scalars(insert(Event).returning(Event), chunk).all()
            db.commit()
            persisted_events.extend(rows)
        except Exception as exc:
            logger.warning(f"Chunked insert failed ({exc}), falling back to row-by-row insert.")
            db.rollback()
            for item in chunk:
                try:
                    row = db.scalar(insert(Event).returning(Event), [item])
                    db.commit()
                    if row:
                        persisted_events.append(row)
                except Exception:
                    db.rollback()
                    failed += 1

    return persisted_events, failed


@router.post("/upload")
def upload_log_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Receives an uploaded security log file (.log, .txt, .json, .ndjson, .csv, .xml).
    Detects format, parses and normalizes records, inserts events into Supabase,
    and executes deterministic detection and incident correlation.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="Uploaded file has no filename.")

    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unsupported file format '{ext or 'unknown'}'. "
                "Only .log, .txt, .json, .ndjson, .csv, and .xml files are permitted."
            )
        )

    try:
        content_bytes = file.file.read()
        if len(content_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds maximum allowed size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB."
            )
        content = content_bytes.decode("utf-8", errors="replace")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to read uploaded file: {str(exc)}")

    if not content.strip():
        return {
            "filename": file.filename,
            "format": ext.lstrip(".") or "text",
            "total_records": 0,
            "parsed_records": 0,
            "failed_records": 0,
            "alerts_created": 0,
            "incidents_created": 0,
            "warnings": ["Uploaded file is empty."],
        }

    # 1. Parse and normalize
    try:
        norm_events, fmt, total, parsed, failed = parse_and_normalize(file.filename, content)
    except Exception as exc:
        logger.error(f"Error parsing log file {file.filename}: {exc}", exc_info=True)
        return {
            "filename": file.filename,
            "format": "unknown",
            "total_records": 0,
            "parsed_records": 0,
            "failed_records": 1,
            "alerts_created": 0,
            "incidents_created": 0,
            "error": str(exc)
        }

    # 2. Batch insert valid events into Supabase PostgreSQL
    persisted_events: List[Event] = []
    if norm_events:
        try:
            persisted_events, insert_failed = bulk_insert_events(norm_events, db)
            failed += insert_failed
        except Exception as exc:
            logger.error(f"Database error during bulk insert: {exc}", exc_info=True)
            raise HTTPException(status_code=500, detail="Database error persisting log events.")

    # 3. Run deterministic detection engine on persisted events (with real DB IDs)
    alerts_created = 0
    incidents_created = 0
    created_alerts = []
    if persisted_events:
        try:
            created_alerts, incidents = run_detection(persisted_events, db)
            alerts_created = len(created_alerts)
            incidents_created = len(incidents)
        except Exception as exc:
            logger.error(f"Error executing detection engine on uploaded events: {exc}", exc_info=True)

    return {
        "filename": file.filename,
        "format": fmt,
        "total_records": total,
        "parsed_records": len(persisted_events),
        "failed_records": failed,
        "alerts_created": alerts_created,
        "incidents_created": incidents_created,
        "alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "detection_rule": a.detection_rule,
                "source_ip": a.source_ip,
            }
            for a in created_alerts
        ],
    }
