from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AlertRecord(BaseModel):
    alert_id: str
    category: str
    severity: str
    status: str
    state: str
    title: str
    explanation: str
    driver_name: Optional[str] = None
    sha256: Optional[str] = None
    cve_id: Optional[str] = None
    evidence: List[Dict[str, Any]] = Field(default_factory=list)
    source_file: Optional[str] = None
    source_run_id: Optional[str] = None
    base_run_id: Optional[str] = None
    target_run_id: Optional[str] = None
    inventory_scan_id: Optional[str] = None
    device_id: Optional[str] = None
    detected_at: str
    last_detected_at: str
    occurrence_count: int = 1
    review_status: str = "open"
    acknowledged_at: Optional[str] = None
    resolved_at: Optional[str] = None
    history: List[Dict[str, Any]] = Field(default_factory=list)


class AlertListResponse(BaseModel):
    items: List[AlertRecord]
    total: int
    page: int
    page_size: int
    total_pages: int


class AlertSummaryResponse(BaseModel):
    total: int
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_status: Dict[str, int] = Field(default_factory=dict)
    by_category: Dict[str, int] = Field(default_factory=dict)
    critical_high_open: int = 0
    open_critical: int = 0
    open_high: int = 0
    requiring_analyst_review: int = 0
    unread: int = 0
    recent: List[AlertRecord] = Field(default_factory=list)
    available: bool = True
    source_file: Optional[str] = None
    source_exists: bool = True
    last_modified: Optional[str] = None
    error: Optional[str] = None


class AlertActionRequest(BaseModel):
    note: Optional[str] = None


class AlertDetailResponse(BaseModel):
    found: bool
    alert: Optional[AlertRecord] = None
    message: Optional[str] = None


class AlertHistoryResponse(BaseModel):
    found: bool
    items: List[Dict[str, Any]] = Field(default_factory=list)
    total: int = 0
