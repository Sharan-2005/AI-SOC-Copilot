from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.services.endpoint_monitor import get_endpoint_status, get_host_telemetry
from app.services.windows_event_collector import windows_event_collector
from app.services.local_log_watcher import local_log_watcher
from app.services.icmp_monitor import icmp_monitor_service

router = APIRouter(prefix="/api/endpoint", tags=["Endpoint Monitoring"])


class WatchPathRequest(BaseModel):
    path: str = Field(..., min_length=1, description="Local log file or directory path to watch")


class WindowsChannelsRequest(BaseModel):
    channels: Optional[List[str]] = Field(default=None, description="Channels: Security, System, Application")


@router.get("/status")
def endpoint_status() -> Dict[str, Any]:
    """Returns local computer telemetry, Windows Event Log status, file watcher, and ICMP status."""
    return get_endpoint_status()


@router.get("/host")
def endpoint_host() -> Dict[str, Any]:
    """Returns real host OS, CPU, RAM, and IP information."""
    return get_host_telemetry()


@router.post("/windows-events/start")
def start_windows_events(payload: Optional[WindowsChannelsRequest] = None) -> Dict[str, Any]:
    try:
        return windows_event_collector.start(channels=payload.channels if payload else None)
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/windows-events/stop")
def stop_windows_events() -> Dict[str, Any]:
    return windows_event_collector.stop()


@router.post("/windows-events/collect-now")
def collect_windows_events_now(payload: Optional[WindowsChannelsRequest] = None) -> Dict[str, Any]:
    return windows_event_collector.collect_once(channels=payload.channels if payload else None)


@router.get("/watched-paths")
def list_watched_paths() -> Dict[str, Any]:
    return local_log_watcher.get_status()


@router.post("/watched-paths")
def add_watched_path(payload: WatchPathRequest) -> Dict[str, Any]:
    try:
        paths = local_log_watcher.add_path(payload.path)
        return {"status": "success", "watched_paths": paths, "watcher": local_log_watcher.get_status()}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.delete("/watched-paths")
def remove_watched_path(path: str) -> Dict[str, Any]:
    paths = local_log_watcher.remove_path(path)
    return {"status": "success", "watched_paths": paths, "watcher": local_log_watcher.get_status()}


@router.post("/log-watcher/start")
def start_log_watcher() -> Dict[str, Any]:
    return local_log_watcher.start()


@router.post("/log-watcher/stop")
def stop_log_watcher() -> Dict[str, Any]:
    return local_log_watcher.stop()


@router.post("/log-watcher/scan-now")
def scan_watched_logs_now() -> Dict[str, Any]:
    return local_log_watcher.scan_once()


@router.post("/start-all")
def start_all_endpoint_monitors() -> Dict[str, Any]:
    """Starts Windows Event Logs, Local Log Watcher, and ICMP Capture (if Npcap is available)."""
    errors: List[str] = []
    if windows_event_collector.is_windows:
        try:
            windows_event_collector.start()
        except Exception as exc:
            errors.append(f"Windows Events: {exc}")

    local_log_watcher.start()

    if not icmp_monitor_service.is_running:
        try:
            icmp_monitor_service.start()
        except Exception as exc:
            errors.append(f"ICMP Capture: {exc}")

    return {
        "status": "partial" if errors else "active",
        "warnings": errors,
        "endpoint": get_endpoint_status(),
    }


@router.post("/stop-all")
def stop_all_endpoint_monitors() -> Dict[str, Any]:
    """Stops all local computer monitoring workers cleanly."""
    if windows_event_collector.is_running:
        windows_event_collector.stop()
    if local_log_watcher.is_running:
        local_log_watcher.stop()
    if icmp_monitor_service.is_running:
        try:
            icmp_monitor_service.stop()
        except Exception:
            pass
    return {"status": "stopped", "endpoint": get_endpoint_status()}
