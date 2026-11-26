import os
import re


def detect_file_type(filename: str, sample_content: str) -> str:
    """
    Detect log format from filename extension and content preview.
    Returns: 'json', 'ndjson', 'csv', 'xml', 'zeek', 'apache', 'nginx', 'syslog', 'log', or 'text'.
    """
    ext = os.path.splitext(filename)[1].lower()
    sample = sample_content.strip()
    lines = sample.splitlines()
    first_line = lines[0].strip() if lines else ""

    # 1. Explicit structured extensions
    if ext == ".xml" or sample.startswith("<"):
        return "xml"
    if ext == ".ndjson":
        return "json"
    if ext == ".json":
        return "json"
    if ext == ".csv":
        return "csv"

    # 2. Zeek TSV header signature
    if any(ln.startswith("#fields") or ln.startswith("#separator") for ln in lines[:10]):
        return "zeek"

    # 3. JSON / NDJSON / Suricata EVE / Wazuh JSON content signature
    if sample.startswith("[") or sample.startswith("{"):
        return "json"

    # 4. Apache / Nginx combined log format
    combined_log_pattern = re.compile(
        r'^\S+ \S+ \S+ \[[^\]]+\] "\S+ .*? \S+" \d{3} \S+'
    )
    if combined_log_pattern.match(first_line):
        if "nginx" in filename.lower():
            return "nginx"
        return "apache"

    # 5. CSV characteristics (comma or semicolon header)
    if ("," in first_line or ";" in first_line) and (
        "ip" in first_line.lower()
        or "time" in first_line.lower()
        or "event" in first_line.lower()
        or "src" in first_line.lower()
    ):
        return "csv"

    if ext == ".log":
        return "log"
    if ext == ".txt":
        return "text"

    return "text"
