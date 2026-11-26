import logging
from typing import Dict, Any, List, Union
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.event import Event
from app.ingestion.normalizer import normalize_event_dict
from app.detection.detection_engine import run_detection

logger = logging.getLogger("routers.ingest")

router = APIRouter(prefix="/api/ingest", tags=["Structured Log Ingestion"])


def _ingest_structured_records(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]],
    default_source: str,
    db: Session,
) -> Dict[str, Any]:
    records = payload if isinstance(payload, list) else [payload]
    if not records:
        raise HTTPException(status_code=400, detail="Payload must contain at least one log record.")

    persisted: List[Event] = []
    failed = 0
    for rec in records:
        if not isinstance(rec, dict):
            failed += 1
            continue
        try:
            norm = normalize_event_dict(rec, default_source=default_source)
            ev = Event(**norm)
            db.add(ev)
            persisted.append(ev)
        except Exception as exc:
            logger.warning(f"Failed normalizing {default_source} record: {exc}")
            failed += 1

    if persisted:
        db.commit()
        for ev in persisted:
            db.refresh(ev)

    alerts, incidents = run_detection(persisted, db) if persisted else ([], [])
    return {
        "status": "success",
        "source": default_source,
        "total_records": len(records),
        "parsed_records": len(persisted),
        "failed_records": failed,
        "alerts_created": len(alerts),
        "incidents_created": len(incidents),
        "event_ids": [e.id for e in persisted],
    }


@router.post("/event")
def ingest_single_event(
    payload: Dict[str, Any] = Body(...),
    db: Session = Depends(get_db),
):
    """Ingests and normalizes a single unstructured or canonical security event."""
    return _ingest_structured_records(payload, "api_ingest", db)


@router.post("/suricata")
def ingest_suricata_eve(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]] = Body(...),
    db: Session = Depends(get_db),
):
    """Ingests raw Suricata EVE JSON event(s), normalizes fields, and runs detection."""
    return _ingest_structured_records(payload, "suricata", db)


@router.post("/wazuh")
def ingest_wazuh_alerts(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]] = Body(...),
    db: Session = Depends(get_db),
):
    """Ingests raw Wazuh JSON alert(s), normalizes fields, and runs detection."""
    return _ingest_structured_records(payload, "wazuh", db)


@router.post("/zeek")
def ingest_zeek_records(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]] = Body(...),
    db: Session = Depends(get_db),
):
    """Ingests Zeek JSON connection/DNS/HTTP record(s), normalizes fields, and runs detection."""
    return _ingest_structured_records(payload, "zeek", db)
