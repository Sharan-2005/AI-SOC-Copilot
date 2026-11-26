from datetime import datetime, timezone
from fastapi import APIRouter, Query
from app.config import settings
from app.database.connection import check_database_connection
from app.detection.rules import RULE_REGISTRY
from app.ai.gemini_client import gemini_client_service
from app.integrations.virustotal import virustotal_service
from app.services.icmp_monitor import icmp_monitor_service

router = APIRouter(prefix="/api", tags=["Health"])


@router.get("/health")
def health_check(
    probe: bool = Query(default=False, description="When true, executes live connectivity probes to external APIs (Gemini, VirusTotal)")
):
    """
    Returns comprehensive system health across Backend, Supabase PostgreSQL,
    Google Gemini AI, VirusTotal Threat Intel, Deterministic Detection Engine, and ICMP Capture.
    """
    db_status = check_database_connection()
    gemini_status = gemini_client_service.check_health(probe=probe)
    vt_status = virustotal_service.check_health(probe=probe)
    icmp_status = icmp_monitor_service.get_status()

    if icmp_status.get("is_running"):
        icmp_health = {
            "status": "ONLINE",
            "active": True,
            "driver_available": icmp_status.get("driver_available", False),
            "interface": icmp_status.get("interface"),
            "message": f"Live capture active on {icmp_status.get('interface')}.",
        }
    elif icmp_status.get("capture_error"):
        icmp_health = {
            "status": "OFFLINE",
            "active": False,
            "driver_available": icmp_status.get("driver_available", False),
            "message": icmp_status.get("capture_error"),
        }
    elif icmp_status.get("driver_available"):
        icmp_health = {
            "status": "ONLINE",
            "active": False,
            "driver_available": True,
            "interface": icmp_status.get("interface"),
            "message": "Npcap driver ready; live monitor is in standby.",
        }
    else:
        icmp_health = {
            "status": "DEGRADED",
            "active": False,
            "driver_available": False,
            "message": icmp_status.get("driver_message") or "Npcap driver unavailable on this host.",
        }

    services = {
        "backend": {
            "status": "ONLINE",
            "version": "1.0.0",
            "environment": settings.ENVIRONMENT,
            "message": "FastAPI core service operational.",
        },
        "supabase": {
            "status": "ONLINE" if db_status["connected"] else "OFFLINE",
            "connected": db_status["connected"],
            "dialect": db_status["dialect"],
            "latency_ms": db_status["latency_ms"],
            "message": "PostgreSQL connection healthy." if db_status["connected"] else (db_status.get("error") or "Database unreachable."),
        },
        "gemini": gemini_status,
        "virustotal": vt_status,
        "detection_engine": {
            "status": "ONLINE",
            "rules_count": len(RULE_REGISTRY),
            "message": f"Deterministic engine operational ({len(RULE_REGISTRY)} active rules).",
        },
        "icmp_capture": icmp_health,
    }

    return {
        "status": "ok" if db_status["connected"] else "degraded",
        "service": "AI SOC Copilot Backend",
        "version": "1.0.0",
        "environment": settings.ENVIRONMENT,
        "database": db_status,
        "services": services,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
