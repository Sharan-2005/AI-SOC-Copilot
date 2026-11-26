import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.integrations.virustotal import is_public_ip
from app.models.threat_intel import ThreatIntelligence

logger = logging.getLogger("integrations.abuseipdb")

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBService:
    """Optional AbuseIPDB IP Reputation integration with PostgreSQL caching."""

    def lookup_ip(self, ip: str, db: Optional[Session] = None, force_refresh: bool = False) -> Dict[str, Any]:
        ip_clean = (ip or "").strip()
        try:
            ipaddress.ip_address(ip_clean)
        except ValueError:
            raise ValueError(f"Invalid IP address: '{ip}'")

        if not is_public_ip(ip_clean):
            return {
                "status": "SKIPPED_PRIVATE_IP",
                "available": True,
                "source": "abuseipdb",
                "indicator": ip_clean,
                "reputation": "private_network",
                "risk_score": 0,
                "message": "Private or reserved IP — skipped external AbuseIPDB query.",
            }

        api_key = (settings.ABUSEIPDB_API_KEY or "").strip()
        if not api_key:
            return {
                "status": "NOT CONFIGURED",
                "available": False,
                "source": "abuseipdb",
                "indicator": ip_clean,
                "reputation": "unavailable",
                "risk_score": None,
                "error": "ABUSEIPDB_API_KEY is not configured.",
            }

        if not force_refresh and db is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=settings.THREAT_INTEL_CACHE_TTL_HOURS)
            cached = db.scalar(
                select(ThreatIntelligence).where(
                    ThreatIntelligence.indicator == ip_clean,
                    ThreatIntelligence.source == "abuseipdb",
                )
            )
            if cached and cached.checked_at:
                checked = cached.checked_at.replace(tzinfo=timezone.utc) if cached.checked_at.tzinfo is None else cached.checked_at
                if checked >= cutoff and isinstance(cached.raw_result, dict):
                    res = dict(cached.raw_result)
                    res["cached"] = True
                    return res

        try:
            with httpx.Client(timeout=settings.THREAT_INTEL_TIMEOUT_SECONDS) as client:
                resp = client.get(
                    ABUSEIPDB_CHECK_URL,
                    headers={"Key": api_key, "Accept": "application/json"},
                    params={"ipAddress": ip_clean, "maxAgeInDays": "90"},
                )

            if resp.status_code == 200:
                payload = resp.json().get("data", {})
                score = int(payload.get("abuseConfidenceScore", 0) or 0)
                reputation = "malicious" if score >= 50 else ("suspicious" if score >= 15 else "clean")
                result = {
                    "status": "ONLINE",
                    "available": True,
                    "cached": False,
                    "source": "abuseipdb",
                    "indicator": ip_clean,
                    "reputation": reputation,
                    "risk_score": score,
                    "total_reports": payload.get("totalReports", 0),
                    "country_code": payload.get("countryCode"),
                    "isp": payload.get("isp"),
                    "usage_type": payload.get("usageType"),
                    "domain": payload.get("domain"),
                    "error": None,
                }
                if db is not None:
                    try:
                        existing = db.scalar(
                            select(ThreatIntelligence).where(
                                ThreatIntelligence.indicator == ip_clean,
                                ThreatIntelligence.source == "abuseipdb",
                            )
                        )
                        now = datetime.now(timezone.utc)
                        if existing:
                            existing.reputation = reputation
                            existing.risk_score = score
                            existing.raw_result = result
                            existing.checked_at = now
                        else:
                            db.add(ThreatIntelligence(
                                indicator=ip_clean,
                                indicator_type="ip",
                                source="abuseipdb",
                                reputation=reputation,
                                risk_score=score,
                                raw_result=result,
                                checked_at=now,
                            ))
                        db.commit()
                    except Exception:
                        db.rollback()
                return result

            if resp.status_code == 429:
                return {
                    "status": "RATE LIMITED",
                    "available": False,
                    "source": "abuseipdb",
                    "indicator": ip_clean,
                    "reputation": "rate_limited",
                    "risk_score": None,
                    "error": "AbuseIPDB API rate limit reached.",
                }

            return {
                "status": "DEGRADED",
                "available": False,
                "source": "abuseipdb",
                "indicator": ip_clean,
                "reputation": "error",
                "risk_score": None,
                "error": f"AbuseIPDB returned HTTP {resp.status_code}.",
            }
        except httpx.TimeoutException:
            return {
                "status": "OFFLINE",
                "available": False,
                "source": "abuseipdb",
                "indicator": ip_clean,
                "reputation": "timeout",
                "risk_score": None,
                "error": "AbuseIPDB request timed out.",
            }
        except httpx.RequestError:
            return {
                "status": "OFFLINE",
                "available": False,
                "source": "abuseipdb",
                "indicator": ip_clean,
                "reputation": "offline",
                "risk_score": None,
                "error": "Unable to reach AbuseIPDB API.",
            }


abuseipdb_service = AbuseIPDBService()
