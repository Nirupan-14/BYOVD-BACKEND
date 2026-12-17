from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class MonitorStatusResponse(BaseModel):
    state: str
    scheduler_state: str = "stopped"
    scan_state: str = "idle"
    worker_state: str = "idle"
    worker_alive: bool
    monitoring_state: str = "STOPPED"
    scan_stop_requested: bool = False
    runs_started: int = 0
    interval_seconds: int
    current_run_id: Optional[str] = None
    last_run_id: Optional[str] = None
    last_error: Optional[str] = None
    started_at: Optional[str] = None
    last_completed_at: Optional[str] = None
    runs_dir: str
    canonical_outputs_preserved: bool = True
    nvd_cache_preserved: bool = True
    platform: str
    device_name: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    alert_evaluation_state: str = "idle"
    alert_evaluation_message: Optional[str] = None
    alert_evaluation_updated_at: Optional[str] = None


class MonitorActionResponse(MonitorStatusResponse):
    ok: bool
    message: str


class MonitorStageConfig(BaseModel):
    name: str
    script: str
    windows_only: bool = False
    timeout_seconds: int = 0
    description: str = ""


class MonitorConfigResponse(BaseModel):
    interval_seconds: int
    autostart_enabled: bool = False
    runs_dir: str
    state_dir: str
    project_root: str
    stop_on_failure: bool
    platform: str
    canonical_outputs_preserved: bool = True
    nvd_cache_preserved: bool = True
    alert_evaluation: Optional[Dict[str, Any]] = None
    stages: List[MonitorStageConfig] = Field(default_factory=list)


class MonitorConfigUpdateRequest(BaseModel):
    interval_seconds: Optional[int] = Field(default=None, ge=10, le=86400)


class MonitorConfigUpdateResponse(BaseModel):
    ok: bool
    message: str
    config: MonitorConfigResponse
    status: MonitorStatusResponse


class MonitorRunSummary(BaseModel):
    run_id: Optional[str] = None
    mode: Optional[str] = None
    status: Optional[str] = None
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    error: Optional[str] = None
    summary: Dict[str, Any] = Field(default_factory=dict)
    run_dir: Optional[str] = None


class MonitorRunsResponse(BaseModel):
    items: List[Dict[str, Any]]
    total: int
    summary: Dict[str, int] = Field(default_factory=dict)


class MonitorRunDetailResponse(BaseModel):
    found: bool
    run: Optional[Dict[str, Any]] = None
    message: Optional[str] = None


class MonitorLogFile(BaseModel):
    name: str
    path: str
    tail: List[str] = Field(default_factory=list)


class MonitorLogsResponse(BaseModel):
    run_id: Optional[str] = None
    found: bool
    logs: List[MonitorLogFile] = Field(default_factory=list)
    message: Optional[str] = None


class MonitorDiscoveredDriversResponse(BaseModel):
    run_id: Optional[str] = None
    found: bool
    source_file: Optional[str] = None
    rows: List[Dict[str, Any]] = Field(default_factory=list)
    total: int = 0
    message: Optional[str] = None


class ComparisonDomainResult(BaseModel):
    domain: str
    base_file: Optional[str] = None
    target_file: Optional[str] = None
    base_available: bool = False
    target_available: bool = False
    base_reason: Optional[str] = None
    target_reason: Optional[str] = None
    incomplete: bool = False
    comparable: bool = True
    message: Optional[str] = None
    added: List[Dict[str, Any]] = Field(default_factory=list)
    removed: List[Dict[str, Any]] = Field(default_factory=list)
    modified: List[Dict[str, Any]] = Field(default_factory=list)
    counts: Dict[str, Any] = Field(default_factory=dict)
    notes: List[str] = Field(default_factory=list)
    duplicate_records: Dict[str, Any] = Field(default_factory=dict)
    duplicate_counts: Dict[str, Any] = Field(default_factory=dict)
    unkeyed_rows: Dict[str, Any] = Field(default_factory=dict)


class ComparisonRunRef(BaseModel):
    run_id: Optional[str] = None
    status: Optional[str] = None
    platform: Optional[str] = None
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    run_dir: Optional[str] = None


class ComparisonResponse(BaseModel):
    found: bool
    status: str
    comparable: Optional[bool] = None
    incomplete: Optional[bool] = None
    base_run: Optional[ComparisonRunRef] = None
    target_run: Optional[ComparisonRunRef] = None
    warnings: List[str] = Field(default_factory=list)
    incomplete_reasons: List[str] = Field(default_factory=list)
    domains: Dict[str, ComparisonDomainResult] = Field(default_factory=dict)
    summary: Dict[str, Any] = Field(default_factory=dict)
    message: Optional[str] = None
    error: Optional[str] = None
    runs_available: Optional[int] = None
    driver_filter: Optional[str] = None


class ComparisonHistoryItem(BaseModel):
    base_run_id: str
    target_run_id: str
    status: str
    comparable: Optional[bool] = None
    incomplete: Optional[bool] = None
    summary: Dict[str, Any] = Field(default_factory=dict)
    incomplete_reasons: List[str] = Field(default_factory=list)


class ComparisonHistoryResponse(BaseModel):
    found: bool
    items: List[ComparisonHistoryItem] = Field(default_factory=list)
    total: int = 0
