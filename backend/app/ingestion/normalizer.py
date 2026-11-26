import datetime
from datetime import timezone
import re
from typing import Dict, Any, Optional

COMMON_DATE_FORMATS = [
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S%z",
    "%d/%b/%Y:%H:%M:%S %z",
]

SYSLOG_MONTH_DAY_TIME_RE = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}$")


def parse_iso_or_flexible_timestamp(val: Any) -> datetime.datetime:
    """Parse flexible timestamp (ISO-8601, epoch seconds, syslog, Apache/Nginx) to UTC."""
    if not val:
        return datetime.datetime.now(timezone.utc)
    if isinstance(val, datetime.datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc)
    if isinstance(val, (int, float)):
        try:
            return datetime.datetime.fromtimestamp(float(val), tz=timezone.utc)
        except Exception:
            return datetime.datetime.now(timezone.utc)

    if isinstance(val, str):
        val_str = val.strip()
        if not val_str:
            return datetime.datetime.now(timezone.utc)

        # Numeric epoch string (e.g. Zeek 'ts' = 1726574400.123456)
        if re.fullmatch(r"\d+(?:\.\d+)?", val_str):
            try:
                return datetime.datetime.fromtimestamp(float(val_str), tz=timezone.utc)
            except Exception:
                pass

        # ISO-8601 (Python 3.11+ handles Z and offsets)
        try:
            clean_str = val_str.replace("Z", "+00:00")
            dt = datetime.datetime.fromisoformat(clean_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            pass

        # Syslog timestamp without year: prepend explicit year to avoid Python 3.15 deprecation
        if SYSLOG_MONTH_DAY_TIME_RE.match(val_str):
            try:
                now_utc = datetime.datetime.now(timezone.utc)
                normalized_ws = " ".join(val_str.split())
                dt = datetime.datetime.strptime(
                    f"{now_utc.year} {normalized_ws}", "%Y %b %d %H:%M:%S"
                ).replace(tzinfo=timezone.utc)
                return dt
            except Exception:
                pass

        for fmt in COMMON_DATE_FORMATS:
            try:
                dt = datetime.datetime.strptime(val_str, fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except Exception:
                continue

    return datetime.datetime.now(timezone.utc)


def normalize_port(val: Any) -> Optional[int]:
    """Safely convert port to integer (1..65535) or return None."""
    if val is None or val == "" or val == "-":
        return None
    try:
        p = int(val)
        if 1 <= p <= 65535:
            return p
        return None
    except (ValueError, TypeError):
        return None


def normalize_severity(val: Any, source_hint: str = "") -> Optional[str]:
    """
    Normalizes textual or numeric severity levels (Suricata 1-3, Wazuh 0-15, syslog 0-7)
    into canonical CRITICAL / HIGH / MEDIUM / LOW.
    """
    if val is None or val == "":
        return None

    if isinstance(val, str):
        v = val.strip().upper()
        if v in ("CRITICAL", "CRIT", "EMERGENCY", "ALERT", "FATAL"):
            return "CRITICAL"
        if v in ("HIGH", "ERR", "ERROR"):
            return "HIGH"
        if v in ("MEDIUM", "MED", "WARN", "WARNING", "NOTICE"):
            return "MEDIUM"
        if v in ("LOW", "INFO", "INFORMATIONAL", "DEBUG"):
            return "LOW"
        if v.isdigit():
            val = int(v)
        else:
            return None

    if isinstance(val, (int, float)):
        num = int(val)
        if "suricata" in source_hint.lower():
            if num <= 1:
                return "HIGH"
            if num == 2:
                return "MEDIUM"
            return "LOW"
        if "wazuh" in source_hint.lower():
            if num >= 12:
                return "CRITICAL"
            if num >= 8:
                return "HIGH"
            if num >= 4:
                return "MEDIUM"
            return "LOW"
        # Generic 1-10 or syslog
        if num >= 9:
            return "CRITICAL"
        if num >= 7:
            return "HIGH"
        if num >= 4:
            return "MEDIUM"
        return "LOW"

    return None


def _detect_structured_log_source(raw_record: Dict[str, Any], default_source: str) -> str:
    """Identifies Suricata EVE, Wazuh JSON, or Zeek JSON records automatically."""
    if raw_record.get("source"):
        return str(raw_record["source"])

    # Suricata EVE JSON signatures
    if any(k in raw_record for k in ("dest_ip", "dest_port", "flow_id", "in_iface")) or (
        isinstance(raw_record.get("alert"), dict) and "signature" in raw_record["alert"]
    ):
        return "suricata"

    # Wazuh JSON alert signatures
    if isinstance(raw_record.get("rule"), dict) and (
        isinstance(raw_record.get("agent"), dict) or "full_log" in raw_record or "decoder" in raw_record
    ):
        return "wazuh"

    # Zeek JSON signatures
    if any(k in raw_record for k in ("id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p")) or (
        "uid" in raw_record and "ts" in raw_record
    ):
        return "zeek"

    return default_source


def normalize_event_dict(raw_record: Dict[str, Any], default_source: str = "log_upload") -> Dict[str, Any]:
    """
    Converts heterogeneous log dictionaries (JSON, CSV, Syslog, Apache, Nginx,
    Suricata EVE, Wazuh, Zeek, XML) into canonical Event model fields.
    Does not invent data; missing fields default to None. Preserves raw_record.
    """
    source = _detect_structured_log_source(raw_record, default_source)
    wazuh_data = raw_record.get("data") if isinstance(raw_record.get("data"), dict) else {}
    wazuh_agent = raw_record.get("agent") if isinstance(raw_record.get("agent"), dict) else {}
    wazuh_rule = raw_record.get("rule") if isinstance(raw_record.get("rule"), dict) else {}
    suricata_alert = raw_record.get("alert") if isinstance(raw_record.get("alert"), dict) else {}
    suricata_http = raw_record.get("http") if isinstance(raw_record.get("http"), dict) else {}

    # 1. Timestamps
    raw_ts = (
        raw_record.get("timestamp")
        or raw_record.get("time")
        or raw_record.get("@timestamp")
        or raw_record.get("ts")
        or raw_record.get("datetime")
        or raw_record.get("date")
    )
    timestamp = parse_iso_or_flexible_timestamp(raw_ts)

    # 2. Host
    host = (
        raw_record.get("host")
        or raw_record.get("hostname")
        or raw_record.get("server")
        or wazuh_agent.get("name")
        or suricata_http.get("hostname")
        or None
    )

    # 3. Network Addresses & Ports (covers standard, Suricata, Wazuh, and Zeek keys)
    source_ip = (
        raw_record.get("source_ip")
        or raw_record.get("src_ip")
        or raw_record.get("src")
        or raw_record.get("client_ip")
        or raw_record.get("id.orig_h")
        or wazuh_data.get("srcip")
        or raw_record.get("srcip")
        or raw_record.get("ip")
        or None
    )
    if source_ip and isinstance(source_ip, str):
        source_ip = source_ip.strip()

    destination_ip = (
        raw_record.get("destination_ip")
        or raw_record.get("dst_ip")
        or raw_record.get("dest_ip")
        or raw_record.get("dst")
        or raw_record.get("server_ip")
        or raw_record.get("target_ip")
        or raw_record.get("id.resp_h")
        or wazuh_data.get("dstip")
        or wazuh_agent.get("ip")
        or raw_record.get("dstip")
        or None
    )
    if destination_ip and isinstance(destination_ip, str):
        destination_ip = destination_ip.strip()

    source_port = normalize_port(
        raw_record.get("source_port")
        or raw_record.get("src_port")
        or raw_record.get("sport")
        or raw_record.get("id.orig_p")
        or wazuh_data.get("srcport")
    )
    destination_port = normalize_port(
        raw_record.get("destination_port")
        or raw_record.get("dst_port")
        or raw_record.get("dest_port")
        or raw_record.get("dport")
        or raw_record.get("port")
        or raw_record.get("id.resp_p")
        or wazuh_data.get("dstport")
    )

    # 4. Protocol
    protocol = (
        raw_record.get("protocol")
        or raw_record.get("proto")
        or wazuh_data.get("protocol")
        or None
    )
    if protocol and isinstance(protocol, str):
        protocol = protocol.strip().upper()
    elif suricata_http:
        protocol = "HTTP"

    # 5. Event Type classification
    event_type = (
        raw_record.get("event_type")
        or raw_record.get("event")
        or raw_record.get("type")
        or raw_record.get("action")
    )
    if not event_type:
        if source == "zeek":
            if raw_record.get("uri") or raw_record.get("method"):
                event_type = "http_request"
            elif raw_record.get("query"):
                event_type = "dns_query"
            else:
                event_type = "connection"
        elif source == "wazuh":
            rule_desc = str(wazuh_rule.get("description") or raw_record.get("full_log") or "").lower()
            if "failed" in rule_desc or "authentication" in rule_desc or "brute" in rule_desc:
                event_type = "failed_login"
            elif "sudo" in rule_desc or "command" in rule_desc or "exec" in rule_desc:
                event_type = "command_exec"
            elif "sql" in rule_desc or "xss" in rule_desc or "web" in rule_desc:
                event_type = "http_request"
            else:
                event_type = "wazuh_alert"
        else:
            event_type = "generic_log"

    if isinstance(event_type, str):
        event_type = event_type.strip().lower()
        # Map Suricata 'alert' event_type into more descriptive category when possible
        if source == "suricata" and event_type == "alert":
            sig = str(suricata_alert.get("signature") or "").lower()
            if "scan" in sig:
                event_type = "connection"
            elif "sql" in sig or "http" in sig or "web" in sig or suricata_http:
                event_type = "http_request"
            elif "ssh" in sig and "brute" in sig:
                event_type = "failed_login"
        elif source == "suricata" and event_type == "http":
            event_type = "http_request"
        elif source == "suricata" and event_type == "flow":
            event_type = "connection"

    # 6. Severity normalization & Raw Data preservation
    raw_sev = (
        raw_record.get("severity")
        or suricata_alert.get("severity")
        or wazuh_rule.get("level")
    )
    norm_sev = normalize_severity(raw_sev, source_hint=source)

    raw_payload = raw_record.get("raw_data") if isinstance(raw_record.get("raw_data"), dict) else dict(raw_record)
    if norm_sev and "normalized_severity" not in raw_payload:
        raw_payload["normalized_severity"] = norm_sev
    if source == "suricata" and suricata_alert and "signature" not in raw_payload:
        raw_payload["signature"] = suricata_alert.get("signature")
    if source == "suricata" and suricata_http and "url" in suricata_http and "path" not in raw_payload:
        raw_payload["path"] = suricata_http.get("url")
    if source == "wazuh" and raw_record.get("full_log") and "message" not in raw_payload:
        raw_payload["message"] = raw_record.get("full_log")

    return {
        "timestamp": timestamp,
        "source": str(source),
        "host": str(host) if host else None,
        "source_ip": str(source_ip) if source_ip else None,
        "destination_ip": str(destination_ip) if destination_ip else None,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": str(protocol) if protocol else None,
        "event_type": str(event_type),
        "raw_data": raw_payload,
    }
