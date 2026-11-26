import xml.etree.ElementTree as ET
from typing import List, Dict, Any, Tuple


def _element_to_dict(elem: ET.Element) -> Dict[str, Any]:
    """Recursively converts an XML element into a dictionary."""
    data: Dict[str, Any] = {}
    for k, v in elem.attrib.items():
        data[k.strip().lower()] = v.strip()

    children = list(elem)
    if children:
        for child in children:
            tag = child.tag.split("}")[-1].strip().lower()
            child_val: Any = _element_to_dict(child) if list(child) or child.attrib else (child.text or "").strip()
            if tag in data:
                if not isinstance(data[tag], list):
                    data[tag] = [data[tag]]
                data[tag].append(child_val)
            else:
                data[tag] = child_val
    elif elem.text and elem.text.strip():
        data["message"] = elem.text.strip()

    return data


def parse_xml_content(content: str) -> Tuple[List[Dict[str, Any]], int]:
    """
    Safely parses XML security logs (rejecting DOCTYPE/ENTITY declarations to prevent XXE).
    Supports root containers holding <event>, <record>, <log>, <alert>, or arbitrary child records.
    Returns (valid_records, failed_count).
    """
    clean = content.strip()
    if not clean:
        return [], 0

    lowered = clean.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError("Unsafe XML DTD/ENTITY declaration rejected.")

    try:
        root = ET.fromstring(clean)
    except ET.ParseError:
        return [], max(1, len([ln for ln in clean.splitlines() if ln.strip()]))

    records: List[Dict[str, Any]] = []
    failed_count = 0

    children = list(root)
    target_elements = children if children else [root]

    for elem in target_elements:
        try:
            rec = _element_to_dict(elem)
            if rec:
                rec.setdefault("source", "xml_log")
                records.append(rec)
            else:
                failed_count += 1
        except Exception:
            failed_count += 1

    return records, failed_count
