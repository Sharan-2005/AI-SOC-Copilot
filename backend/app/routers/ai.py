import logging
from typing import Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.ai.gemini_client import gemini_client_service
from app.ai.analyzer import (
    analyze_alert_with_ai,
    analyze_incident_with_ai,
    chat_with_copilot,
)

logger = logging.getLogger("routers.ai")

router = APIRouter(prefix="/api/ai", tags=["AI SOC Copilot"])


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000, description="Analyst security question")
    context: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional context such as alert_id, incident_id, or source_ip"
    )


@router.get("/status")
def get_ai_status(probe: bool = Query(default=False, description="Force live Gemini API connectivity probe")):
    """Returns live Gemini AI configuration and connectivity status."""
    return gemini_client_service.check_health(probe=probe)


@router.post("/analyze-alert/{alert_id}")
def analyze_alert(
    alert_id: int,
    refresh: bool = Query(default=False, description="Bypass cached analysis and re-run Gemini"),
    db: Session = Depends(get_db),
):
    """Analyzes an alert using grounded database telemetry, threat intel, and Gemini AI."""
    result = analyze_alert_with_ai(alert_id, db, refresh=refresh)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Alert #{alert_id} not found")
    return result


@router.get("/alert-analysis/{alert_id}")
def get_cached_alert_analysis(alert_id: int, db: Session = Depends(get_db)):
    """Retrieves cached or fresh AI analysis for an alert."""
    result = analyze_alert_with_ai(alert_id, db, refresh=False)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Alert #{alert_id} not found")
    return result


@router.post("/analyze-incident/{incident_id}")
def analyze_incident(
    incident_id: int,
    refresh: bool = Query(default=False, description="Bypass cached analysis and re-run Gemini"),
    db: Session = Depends(get_db),
):
    """Synthesizes a correlated incident timeline using Gemini AI and observed evidence."""
    result = analyze_incident_with_ai(incident_id, db, refresh=refresh)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Incident #{incident_id} not found")
    return result


@router.get("/incident-analysis/{incident_id}")
def get_cached_incident_analysis(incident_id: int, db: Session = Depends(get_db)):
    """Retrieves cached or fresh AI analysis for an incident."""
    result = analyze_incident_with_ai(incident_id, db, refresh=False)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Incident #{incident_id} not found")
    return result


@router.post("/summarize-incident/{incident_id}")
def summarize_incident(
    incident_id: int,
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """Alias endpoint matching API specification for incident summarization."""
    result = analyze_incident_with_ai(incident_id, db, refresh=refresh)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Incident #{incident_id} not found")
    return result


@router.post("/chat")
def copilot_chat(payload: ChatRequest, db: Session = Depends(get_db)):
    """Natural-language SOC Copilot query grounded strictly in database evidence."""
    try:
        return chat_with_copilot(payload.message, payload.context, db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
