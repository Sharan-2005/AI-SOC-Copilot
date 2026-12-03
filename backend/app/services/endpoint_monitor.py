import logging
import platform
import socket
import time
from typing import Dict, Any

import psutil

from app.config import settings
from app.services.windows_event_collector import windows_event_collector
from app.services.local_log_watcher import local_log_watcher
from app.services.icmp_monitor import icmp_monitor_service

logger = logging.getLogger("services.endpoint_monitor")


def get_host_telemetry() -> Dict[str, Any]:
    """Collects real host OS, network, CPU, and memory telemetry for this computer."""
    hostname = socket.gethostname()
    local_ips = []
    try:
        for _iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("169.254."):
                    if addr.address not in local_ips:
                        local_ips.append(addr.address)
    except Exception:
        pass

    mem = psutil.virtual_memory()
    uptime_seconds = max(0, int(time.time() - psutil.boot_time()))

    return {
        "hostname": hostname,
        "os_name": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "local_ips": local_ips or ["127.0.0.1"],
        "cpu_percent": psutil.cpu_percent(interval=None),
        "memory_percent": mem.percent,
        "memory_total_gb": round(mem.total / (1024 ** 3), 2),
        "uptime_seconds": uptime_seconds,
        "desktop_mode": settings.DESKTOP_MODE,
        "monitoring_scope": "LOCAL_ENDPOINT",
        "scope_description": (
            "Monitoring this local Windows computer (Windows Event Logs, selected local log files, "
            "and local network interface ICMP traffic). Does not monitor remote LAN/Internet hosts "
            "unless deployed on a network TAP/SPAN port."
        ),
    }


def get_endpoint_status() -> Dict[str, Any]:
    """Returns unified status for host telemetry, Windows Event Logs, file watcher, and ICMP monitor."""
    return {
        "host": get_host_telemetry(),
        "windows_events": windows_event_collector.get_status(),
        "local_log_watcher": local_log_watcher.get_status(),
        "icmp_monitor": icmp_monitor_service.get_status(),
    }
