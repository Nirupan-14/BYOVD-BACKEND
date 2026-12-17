from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.schemas.monitor import (
    MonitorActionResponse,
    MonitorConfigResponse,
    MonitorConfigUpdateRequest,
    MonitorConfigUpdateResponse,
    MonitorDiscoveredDriversResponse,
    MonitorLogsResponse,
    MonitorRunDetailResponse,
    MonitorRunsResponse,
    MonitorStatusResponse,
)
from app.services.monitor_service import monitor_service

router = APIRouter()


@router.get("/monitor/status", response_model=MonitorStatusResponse)
def monitor_status():
    return monitor_service.status()


@router.post("/monitor/start", response_model=MonitorActionResponse)
def monitor_start():
    res = monitor_service.start()
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("message", "Cannot start monitoring."))
    return res


@router.post("/monitor/stop", response_model=MonitorActionResponse)
def monitor_stop():
    return monitor_service.stop()


@router.post("/monitor/pause", response_model=MonitorActionResponse)
def monitor_pause():
    res = monitor_service.pause()
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("message", "Cannot pause monitoring."))
    return res


@router.post("/monitor/resume", response_model=MonitorActionResponse)
def monitor_resume():
    res = monitor_service.resume()
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("message", "Cannot resume monitoring."))
    return res


@router.post("/monitor/run", response_model=MonitorActionResponse)
def monitor_run_once():
    res = monitor_service.run_once()
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("message", "Cannot start scan."))
    return res


@router.get("/monitor/runs", response_model=MonitorRunsResponse)
def monitor_runs(limit: int = Query(20, ge=1, le=200)):
    items = monitor_service.list_runs(limit=limit)
    summary = monitor_service.run_history_summary()
    return {"items": items, "total": summary["total"], "summary": summary}


@router.get("/monitor/runs/{run_id}", response_model=MonitorRunDetailResponse)
def monitor_run_detail(run_id: str):
    run = monitor_service.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return {"found": True, "run": run}


@router.get("/monitor/logs", response_model=MonitorLogsResponse)
def monitor_logs(run_id: str | None = None, tail_lines: int = Query(200, ge=1, le=2000)):
    res = monitor_service.get_logs(run_id=run_id, tail_lines=tail_lines)
    if run_id and not res.get("found"):
        raise HTTPException(status_code=404, detail=res.get("message", "Run not found."))
    return res


@router.get("/monitor/config", response_model=MonitorConfigResponse)
def monitor_get_config():
    return monitor_service.get_config()


@router.put("/monitor/config", response_model=MonitorConfigUpdateResponse)
def monitor_update_config(payload: MonitorConfigUpdateRequest):
    try:
        return monitor_service.update_config(interval_seconds=payload.interval_seconds)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.get("/monitor/drivers", response_model=MonitorDiscoveredDriversResponse)
def monitor_discovered_drivers(run_id: str | None = None, limit: int = Query(100, ge=1, le=1000)):
    res = monitor_service.newly_discovered_drivers(run_id=run_id, limit=limit)
    if run_id and not res.get("found"):
        # missing run
        raise HTTPException(status_code=404, detail=res.get("message", "Run not found."))
    return res
