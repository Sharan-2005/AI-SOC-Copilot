import csv
import io
from typing import List, Dict, Any, Tuple


def parse_zeek_content(content: str) -> Tuple[List[Dict[str, Any]], int]:
    """
    Parses Zeek TSV logs (#separator / #fields header format) or Zeek JSON lines.
    Returns (valid_records, failed_count).
    """
    records: List[Dict[str, Any]] = []
    failed_count = 0
    lines = content.splitlines()
    if not lines:
        return records, 0

    separator = "\t"
    fields: List[str] = []
    unset_field = "-"
    empty_field = "(empty)"
    log_path = "zeek"

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue

        if line.startswith("#separator"):
            sep_token = line.split(" ", 1)[1].strip() if " " in line else "\\x09"
            if sep_token == "\\x09":
                separator = "\t"
            else:
                try:
                    separator = bytes(sep_token, "utf-8").decode("unicode_escape")
                except Exception:
                    separator = "\t"
            continue

        if line.startswith("#unset_field"):
            parts = line.split(separator, 1)
            if len(parts) == 2:
                unset_field = parts[1].strip()
            continue

        if line.startswith("#empty_field"):
            parts = line.split(separator, 1)
            if len(parts) == 2:
                empty_field = parts[1].strip()
            continue

        if line.startswith("#path"):
            parts = line.split(separator, 1)
            if len(parts) == 2 and parts[1].strip():
                log_path = f"zeek_{parts[1].strip()}"
            continue

        if line.startswith("#fields"):
            parts = line.split(separator)
            fields = [f.strip() for f in parts[1:] if f.strip()]
            continue

        if line.startswith("#"):
            continue

        if fields:
            vals = line.split(separator)
            if len(vals) != len(fields):
                failed_count += 1
                continue
            rec: Dict[str, Any] = {"source": "zeek", "zeek_path": log_path}
            for key, val in zip(fields, vals):
                if val in (unset_field, empty_field, ""):
                    rec[key] = None
                else:
                    rec[key] = val
            records.append(rec)
        else:
            # Fallback: try tab-separated values without header or CSV
            try:
                row = next(csv.reader(io.StringIO(line), delimiter="\t"))
                if len(row) >= 3:
                    records.append({
                        "source": "zeek",
                        "timestamp": row[0],
                        "raw_data": {"fields": row, "original_line": line},
                        "event_type": "connection",
                    })
                else:
                    failed_count += 1
            except Exception:
                failed_count += 1

    return records, failed_count
