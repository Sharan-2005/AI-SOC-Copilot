import json
import logging
import re
from typing import Dict, Any, List, Optional
from sqlalchemy import select, desc, or_
from sqlalchemy.orm import Session, selectinload

from app.models.alert import Alert
from app.models.event import Event
from app.models.incident import Incident
from app.models.mitre import MitreTechnique
from app.detection.rules import get_rule_metadata, RULE_REGISTRY
from app.integrations.virustotal import virustotal_service, is_public_ip
from app.integrations.abuseipdb import abuseipdb_service

logger = logging.getLogger("ai.soc_tools")

CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_untrusted_text(value: Any, max_len: int = 800) -> str:
    """
    Sanitizes untrusted log content before passing it as data context to an LLM.
    Strips control characters and truncates oversized payloads to mitigate prompt injection.
    """
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        text = json.dumps(value, default=str)
    else:
        text = str(value)
    cleaned = CONTROL_CHAR_RE.sub(" ", text).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "... [truncated]"
    return cleaned


def gather_alert_evidence(
    alert_id: int,
    db: Session,
    include_threat_intel: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Retrieves verified database evidence for a given alert:
    - Alert record
    - Triggering Event (if linked) + up to 10 recent related events from the same source IP
    - Authoritative Detection Rule metadata & verified MITRE ATT&CK mapping
    - Optional VirusTotal & AbuseIPDB threat intel (public IPs only)
    """
    alert = db.get(Alert, alert_id)
    if not alert:
        return None

    rule_meta = get_rule_metadata(alert.detection_rule)
    mitre_info: Optional[Dict[str, Any]] = None
    if rule_meta and rule_meta.get("mitre_id") and str(rule_meta["mitre_id"]).startswith("T"):
        tech = db.scalar(
            select(MitreTechnique).where(MitreTechnique.technique_id == rule_meta["mitre_id"])
        )
        mitre_info = {
            "technique_id": rule_meta["mitre_id"],
            "name": tech.name if tech else rule_meta.get("mitre_name"),
            "tactic": tech.tactic if tech else rule_meta.get("category"),
            "description": tech.description if tech else None,
        }

    triggering_event = db.get(Event, alert.event_id) if alert.event_id else None
    related_events: List[Event] = []
    if alert.source_ip:
        related_events = list(
            db.scalars(
                select(Event)
                .where(Event.source_ip == alert.source_ip)
                .order_by(desc(Event.timestamp))
                .limit(10)
            ).all()
        )
    elif triggering_event:
        related_events = [triggering_event]

    def _serialize_event(ev: Event) -> Dict[str, Any]:
        return {
            "event_id": ev.id,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
            "source": ev.source,
            "host": ev.host,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
            "source_port": ev.source_port,
            "destination_port": ev.destination_port,
            "protocol": ev.protocol,
            "event_type": ev.event_type,
            "raw_payload_excerpt": sanitize_untrusted_text(ev.raw_data, max_len=500),
        }

    threat_intel: Dict[str, Any] = {}
    if include_threat_intel and alert.source_ip:
        try:
            threat_intel["virustotal"] = virustotal_service.lookup_ip(alert.source_ip, db=db)
        except ValueError:
            # Non-IP label such as "12 distributed IPs"
            threat_intel["virustotal"] = {
                "status": "SKIPPED_NON_IP",
                "indicator": alert.source_ip,
                "message": "Alert source label represents multiple distributed IPs rather than a single IP address.",
            }
        except Exception as exc:
            threat_intel["virustotal"] = {"status": "ERROR", "error": str(exc)}

        if is_public_ip(alert.source_ip):
            try:
                ab_res = abuseipdb_service.lookup_ip(alert.source_ip, db=db)
                if ab_res.get("status") != "NOT CONFIGURED":
                    threat_intel["abuseipdb"] = ab_res
            except Exception:
                pass

    return {
        "alert": {
            "id": alert.id,
            "title": alert.title,
            "description": sanitize_untrusted_text(alert.description, max_len=600),
            "severity": alert.severity,
            "status": alert.status,
            "detection_rule": alert.detection_rule,
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
            "event_id": alert.event_id,
        },
        "rule_metadata": rule_meta,
        "mitre_technique": mitre_info,
        "triggering_event": _serialize_event(triggering_event) if triggering_event else None,
        "related_events": [_serialize_event(ev) for ev in related_events],
        "threat_intelligence": threat_intel,
    }


def gather_incident_evidence(
    incident_id: int,
    db: Session,
    include_threat_intel: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Retrieves verified database evidence for a correlated security incident.
    """
    incident = db.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.alert_associations))
    )
    if not incident:
        return None

    alert_ids = [assoc.alert_id for assoc in incident.alert_associations]
    correlated_alerts: List[Alert] = []
    if alert_ids:
        correlated_alerts = list(
            db.scalars(
                select(Alert)
                .where(Alert.id.in_(alert_ids))
                .order_by(Alert.timestamp)
            ).all()
        )

    rules_triggered = []
    mitre_techniques: Dict[str, Dict[str, Any]] = {}
    source_ips = set()
    dest_ips = set()

    alerts_payload = []
    for a in correlated_alerts:
        if a.source_ip:
            source_ips.add(a.source_ip)
        if a.destination_ip:
            dest_ips.add(a.destination_ip)
        rmeta = get_rule_metadata(a.detection_rule)
        if rmeta:
            rules_triggered.append(rmeta["rule_id"])
            mid = rmeta.get("mitre_id")
            if mid and str(mid).startswith("T") and mid not in mitre_techniques:
                tech = db.scalar(select(MitreTechnique).where(MitreTechnique.technique_id == mid))
                mitre_techniques[mid] = {
                    "technique_id": mid,
                    "name": tech.name if tech else rmeta.get("mitre_name"),
                    "tactic": tech.tactic if tech else rmeta.get("category"),
                }

        alerts_payload.append({
            "id": a.id,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            "title": a.title,
            "severity": a.severity,
            "status": a.status,
            "detection_rule": a.detection_rule,
            "source_ip": a.source_ip,
            "destination_ip": a.destination_ip,
            "description": sanitize_untrusted_text(a.description, max_len=400),
        })

    threat_intel: Dict[str, Any] = {}
    if include_threat_intel:
        for ip in sorted(source_ips)[:3]:
            try:
                threat_intel[ip] = virustotal_service.lookup_ip(ip, db=db)
            except ValueError:
                continue
            except Exception as exc:
                threat_intel[ip] = {"status": "ERROR", "error": str(exc)}

    return {
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "description": sanitize_untrusted_text(incident.description, max_len=600),
            "severity": incident.severity,
            "status": incident.status,
            "summary": sanitize_untrusted_text(incident.summary, max_len=600),
            "confidence": incident.confidence,
            "created_at": incident.created_at.isoformat() if incident.created_at else None,
            "updated_at": incident.updated_at.isoformat() if incident.updated_at else None,
        },
        "correlated_alerts": alerts_payload,
        "unique_source_ips": sorted(source_ips),
        "unique_destination_ips": sorted(dest_ips),
        "rules_triggered": sorted(set(rules_triggered)),
        "mitre_techniques": list(mitre_techniques.values()),
        "threat_intelligence": threat_intel,
    }


def gather_soc_context_for_chat(
    message: str,
    context: Optional[Dict[str, Any]],
    db: Session,
) -> Dict[str, Any]:
    """
    Collects read-only database evidence relevant to an analyst chat query.
    Automatically resolves explicit context IDs (alert_id, incident_id, source_ip)
    or IDs/IPs mentioned in the analyst question.
    """
    ctx = context or {}
    evidence: Dict[str, Any] = {}

    alert_id = ctx.get("alert_id")
    incident_id = ctx.get("incident_id")
    target_ip = ctx.get("source_ip")

    # Also detect alert/incident IDs or IPv4 addresses referenced in user prompt
    if not alert_id:
        m_alert = re.search(r"\balert\s*#?(\d+)\b", message, re.IGNORECASE)
        if m_alert:
            alert_id = int(m_alert.group(1))
    if not incident_id:
        m_inc = re.search(r"\bincident\s*#?(\d+)\b", message, re.IGNORECASE)
        if m_inc:
            incident_id = int(m_inc.group(1))
    if not target_ip:
        m_ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", message)
        if m_ip:
            target_ip = m_ip.group(0)

    if alert_id:
        ev_alert = gather_alert_evidence(int(alert_id), db)
        if ev_alert:
            evidence["focused_alert"] = ev_alert

    if incident_id:
        ev_inc = gather_incident_evidence(int(incident_id), db)
        if ev_inc:
            evidence["focused_incident"] = ev_inc

    if target_ip:
        try:
            evidence["ip_reputation"] = virustotal_service.lookup_ip(target_ip, db=db)
        except Exception:
            pass
        ip_alerts = list(
            db.scalars(
                select(Alert)
                .where(or_(Alert.source_ip == target_ip, Alert.destination_ip == target_ip))
                .order_by(desc(Alert.timestamp))
                .limit(10)
            ).all()
        )
        evidence["ip_related_alerts"] = [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "detection_rule": a.detection_rule,
                "source_ip": a.source_ip,
                "destination_ip": a.destination_ip,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            }
            for a in ip_alerts
        ]

    # Always include compact recent SOC overview so general questions have factual grounding
    recent_alerts = list(db.scalars(select(Alert).order_by(desc(Alert.timestamp)).limit(8)).all())
    recent_incidents = list(db.scalars(select(Incident).order_by(desc(Incident.created_at)).limit(5)).all())

    evidence["soc_snapshot"] = {
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "detection_rule": a.detection_rule,
                "source_ip": a.source_ip,
                "destination_ip": a.destination_ip,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            }
            for a in recent_alerts
        ],
        "recent_incidents": [
            {
                "id": inc.id,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "confidence": inc.confidence,
            }
            for inc in recent_incidents
        ],
        "detection_rules_summary": [
            {"rule_id": r["rule_id"], "name": r["name"], "mitre_id": r["mitre_id"]}
            for r in RULE_REGISTRY
        ],
    }

    return evidence
