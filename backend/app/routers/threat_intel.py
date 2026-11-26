from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.config import settings
from app.database.connection import get_db
from app.integrations.virustotal import virustotal_service
from app.integrations.abuseipdb import abuseipdb_service

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence"])


@router.get("/status")
def get_threat_intel_status(probe: bool = Query(default=False)):
    """Returns VirusTotal and AbuseIPDB service health."""
    vt_health = virustotal_service.check_health(probe=probe)
    ab_configured = bool((settings.ABUSEIPDB_API_KEY or "").strip())
    return {
        "virustotal": vt_health,
        "abuseipdb": {
            "status": "ONLINE" if ab_configured else "NOT CONFIGURED",
            "configured": ab_configured,
        }
    }


@router.get("/ip/{ip}")
def lookup_ip_reputation(
    ip: str,
    refresh: bool = Query(default=False, description="Force fresh external lookup bypassing cache"),
    db: Session = Depends(get_db),
):
    """Looks up IP reputation via VirusTotal (and AbuseIPDB if configured), with caching."""
    try:
        vt_result = virustotal_service.lookup_ip(ip, db=db, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ab_result = None
    try:
        ab_res = abuseipdb_service.lookup_ip(ip, db=db, force_refresh=refresh)
        if ab_res.get("status") != "NOT CONFIGURED":
            ab_result = ab_res
    except Exception:
        ab_result = None

    return {
        **vt_result,
        "abuseipdb": ab_result,
    }


@router.get("/domain/{domain}")
def lookup_domain_reputation(
    domain: str,
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """Looks up domain reputation via VirusTotal with caching."""
    try:
        return virustotal_service.lookup_domain(domain, db=db, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/hash/{file_hash}")
def lookup_hash_reputation(
    file_hash: str,
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """Looks up MD5/SHA-1/SHA-256 file hash reputation via VirusTotal with caching."""
    try:
        return virustotal_service.lookup_hash(file_hash, db=db, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
