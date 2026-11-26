import ipaddress
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.threat_intel import ThreatIntelligence

logger = logging.getLogger("integrations.virustotal")

VT_BASE_URL = "https://www.virustotal.com/api/v3"
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


def is_public_ip(ip_str: str) -> bool:
    """Returns True only for valid globally routable public IP addresses."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


class VirusTotalService:
    """
    VirusTotal API v3 Threat Intelligence Service.
    Supports IP, Domain, and File Hash lookups with PostgreSQL caching,
    private-IP filtering, rate-limit handling, and live health verification.
    """

    def __init__(self):
        self._last_health_check: Optional[Dict[str, Any]] = None
        self._last_health_ts: float = 0.0
        self._health_cache_ttl: float = 300.0  # 5 minutes

    def _get_cached(self, indicator: str, db: Optional[Session]) -> Optional[ThreatIntelligence]:
        if db is None:
            return None
        cutoff = datetime.now(timezone.utc) - timedelta(hours=settings.THREAT_INTEL_CACHE_TTL_HOURS)
        row = db.scalar(
            select(ThreatIntelligence).where(
                ThreatIntelligence.indicator == indicator,
                ThreatIntelligence.source == "virustotal",
            )
        )
        if row and row.checked_at:
            checked = row.checked_at
            if checked.tzinfo is None:
                checked = checked.replace(tzinfo=timezone.utc)
            if checked >= cutoff:
                return row
        return None

    def _save_cache(
        self,
        indicator: str,
        indicator_type: str,
        reputation: str,
        risk_score: int,
        raw_result: Dict[str, Any],
        db: Optional[Session],
    ) -> None:
        if db is None:
            return
        try:
            existing = db.scalar(
                select(ThreatIntelligence).where(
                    ThreatIntelligence.indicator == indicator,
                    ThreatIntelligence.source == "virustotal",
                )
            )
            now = datetime.now(timezone.utc)
            if existing:
                existing.indicator_type = indicator_type
                existing.reputation = reputation
                existing.risk_score = risk_score
                existing.raw_result = raw_result
                existing.checked_at = now
            else:
                db.add(
                    ThreatIntelligence(
                        indicator=indicator,
                        indicator_type=indicator_type,
                        source="virustotal",
                        reputation=reputation,
                        risk_score=risk_score,
                        raw_result=raw_result,
                        checked_at=now,
                    )
                )
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning(f"Failed caching VirusTotal result for {indicator}: {exc}")

    @staticmethod
    def _parse_vt_attributes(attributes: Dict[str, Any], indicator: str, indicator_type: str) -> Dict[str, Any]:
        stats = attributes.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        timeout_cnt = int(stats.get("timeout", 0) or 0)
        total_engines = malicious + suspicious + harmless + undetected + timeout_cnt

        if malicious >= 3:
            reputation = "malicious"
        elif malicious >= 1 or suspicious >= 2:
            reputation = "suspicious"
        elif total_engines > 0:
            reputation = "clean"
        else:
            reputation = "unknown"

        # Calibrated 0-100 risk score
        if total_engines > 0:
            weighted = (malicious * 1.0 + suspicious * 0.5) / total_engines
            risk_score = min(100, max(int(round(weighted * 100)), malicious * 10 if malicious else 0))
        else:
            risk_score = 0

        parsed: Dict[str, Any] = {
            "status": "ONLINE",
            "available": True,
            "cached": False,
            "source": "virustotal",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "reputation": reputation,
            "risk_score": risk_score,
            "stats": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "timeout": timeout_cnt,
                "total_engines": total_engines,
            },
            "vt_reputation_score": attributes.get("reputation"),
            "country": attributes.get("country"),
            "as_owner": attributes.get("as_owner"),
            "asn": attributes.get("asn"),
            "network": attributes.get("network"),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "meaningful_name": attributes.get("meaningful_name"),
            "categories": attributes.get("categories"),
            "error": None,
        }
        return parsed

    def _query_vt_api(self, endpoint: str, indicator: str, indicator_type: str, db: Optional[Session]) -> Dict[str, Any]:
        api_key = (settings.VIRUSTOTAL_API_KEY or "").strip()
        if not api_key:
            return {
                "status": "NOT CONFIGURED",
                "available": False,
                "cached": False,
                "source": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "reputation": "unavailable",
                "risk_score": None,
                "stats": None,
                "error": "VIRUSTOTAL_API_KEY is not configured.",
            }

        url = f"{VT_BASE_URL}/{endpoint}"
        headers = {"x-apikey": api_key, "Accept": "application/json"}

        try:
            with httpx.Client(timeout=settings.THREAT_INTEL_TIMEOUT_SECONDS) as client:
                resp = client.get(url, headers=headers)

            if resp.status_code == 200:
                data = resp.json().get("data", {})
                attrs = data.get("attributes", {})
                parsed = self._parse_vt_attributes(attrs, indicator, indicator_type)
                self._save_cache(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    reputation=parsed["reputation"],
                    risk_score=parsed["risk_score"],
                    raw_result=parsed,
                    db=db,
                )
                return parsed

            if resp.status_code == 404:
                not_found_res = {
                    "status": "ONLINE",
                    "available": True,
                    "cached": False,
                    "source": "virustotal",
                    "indicator": indicator,
                    "indicator_type": indicator_type,
                    "reputation": "unknown",
                    "risk_score": 0,
                    "stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": 0,
                        "timeout": 0,
                        "total_engines": 0,
                    },
                    "error": "Indicator not found in VirusTotal database.",
                }
                self._save_cache(indicator, indicator_type, "unknown", 0, not_found_res, db)
                return not_found_res

            if resp.status_code == 429:
                return {
                    "status": "RATE LIMITED",
                    "available": False,
                    "cached": False,
                    "source": "virustotal",
                    "indicator": indicator,
                    "indicator_type": indicator_type,
                    "reputation": "rate_limited",
                    "risk_score": None,
                    "stats": None,
                    "error": "VirusTotal API rate limit exceeded. Please retry later.",
                }

            if resp.status_code in (401, 403):
                return {
                    "status": "DEGRADED",
                    "available": False,
                    "cached": False,
                    "source": "virustotal",
                    "indicator": indicator,
                    "indicator_type": indicator_type,
                    "reputation": "auth_error",
                    "risk_score": None,
                    "stats": None,
                    "error": "VirusTotal API authentication failed (check API key permissions).",
                }

            return {
                "status": "DEGRADED",
                "available": False,
                "cached": False,
                "source": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "reputation": "error",
                "risk_score": None,
                "stats": None,
                "error": f"VirusTotal returned HTTP {resp.status_code}.",
            }

        except httpx.TimeoutException:
            return {
                "status": "OFFLINE",
                "available": False,
                "cached": False,
                "source": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "reputation": "timeout",
                "risk_score": None,
                "stats": None,
                "error": "VirusTotal API request timed out.",
            }
        except httpx.RequestError as exc:
            logger.warning(f"VirusTotal connection error: {type(exc).__name__}")
            return {
                "status": "OFFLINE",
                "available": False,
                "cached": False,
                "source": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "reputation": "offline",
                "risk_score": None,
                "stats": None,
                "error": "Unable to reach VirusTotal API (network disconnected or blocked).",
            }
        except Exception as exc:
            logger.error(f"Unexpected VirusTotal error: {type(exc).__name__}")
            return {
                "status": "DEGRADED",
                "available": False,
                "cached": False,
                "source": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "reputation": "error",
                "risk_score": None,
                "stats": None,
                "error": "Unexpected error parsing VirusTotal response.",
            }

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
                "cached": False,
                "source": "virustotal",
                "indicator": ip_clean,
                "indicator_type": "ip",
                "reputation": "private_network",
                "risk_score": 0,
                "stats": None,
                "error": None,
                "message": "Private, loopback, or reserved IP address — not sent to external VirusTotal API.",
            }

        if not force_refresh:
            cached = self._get_cached(ip_clean, db)
            if cached and isinstance(cached.raw_result, dict):
                res = dict(cached.raw_result)
                res["cached"] = True
                res["checked_at"] = cached.checked_at.isoformat() if cached.checked_at else None
                return res

        return self._query_vt_api(f"ip_addresses/{ip_clean}", ip_clean, "ip", db)

    def lookup_domain(self, domain: str, db: Optional[Session] = None, force_refresh: bool = False) -> Dict[str, Any]:
        domain_clean = (domain or "").strip().lower()
        if not DOMAIN_RE.match(domain_clean):
            raise ValueError(f"Invalid domain name: '{domain}'")

        if not force_refresh:
            cached = self._get_cached(domain_clean, db)
            if cached and isinstance(cached.raw_result, dict):
                res = dict(cached.raw_result)
                res["cached"] = True
                res["checked_at"] = cached.checked_at.isoformat() if cached.checked_at else None
                return res

        return self._query_vt_api(f"domains/{domain_clean}", domain_clean, "domain", db)

    def lookup_hash(self, file_hash: str, db: Optional[Session] = None, force_refresh: bool = False) -> Dict[str, Any]:
        hash_clean = (file_hash or "").strip().lower()
        if not HASH_RE.match(hash_clean):
            raise ValueError(f"Invalid file hash (expected MD5, SHA-1, or SHA-256): '{file_hash}'")

        if not force_refresh:
            cached = self._get_cached(hash_clean, db)
            if cached and isinstance(cached.raw_result, dict):
                res = dict(cached.raw_result)
                res["cached"] = True
                res["checked_at"] = cached.checked_at.isoformat() if cached.checked_at else None
                return res

        return self._query_vt_api(f"files/{hash_clean}", hash_clean, "hash", db)

    def check_health(self, probe: bool = False) -> Dict[str, Any]:
        """
        Verifies VirusTotal connectivity without leaking secrets or wasting quota.
        """
        api_key = (settings.VIRUSTOTAL_API_KEY or "").strip()
        if not api_key:
            return {
                "status": "NOT CONFIGURED",
                "configured": False,
                "connected": False,
                "message": "VIRUSTOTAL_API_KEY is not configured.",
            }

        now = time.monotonic()
        if not probe and self._last_health_check and (now - self._last_health_ts) < self._health_cache_ttl:
            return self._last_health_check

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(
                    f"{VT_BASE_URL}/ip_addresses/8.8.8.8",
                    headers={"x-apikey": api_key, "Accept": "application/json"},
                )
            if resp.status_code == 200:
                result = {
                    "status": "ONLINE",
                    "configured": True,
                    "connected": True,
                    "message": "VirusTotal API v3 reachable and authenticated.",
                }
            elif resp.status_code == 429:
                result = {
                    "status": "RATE LIMITED",
                    "configured": True,
                    "connected": True,
                    "message": "VirusTotal API quota/rate limit reached.",
                }
            elif resp.status_code in (401, 403):
                result = {
                    "status": "DEGRADED",
                    "configured": True,
                    "connected": False,
                    "message": "VirusTotal API key rejected (401/403).",
                }
            else:
                result = {
                    "status": "DEGRADED",
                    "configured": True,
                    "connected": False,
                    "message": f"VirusTotal returned HTTP {resp.status_code}.",
                }
        except httpx.TimeoutException:
            result = {
                "status": "OFFLINE",
                "configured": True,
                "connected": False,
                "message": "VirusTotal API health check timed out.",
            }
        except httpx.RequestError:
            result = {
                "status": "OFFLINE",
                "configured": True,
                "connected": False,
                "message": "VirusTotal API unreachable (network offline).",
            }

        self._last_health_check = result
        self._last_health_ts = now
        return result


virustotal_service = VirusTotalService()
