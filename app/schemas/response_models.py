from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DataSourceStatus(BaseModel):
    key: str
    label: str
    group: str
    filename: Optional[str] = None
    exists: bool = False
    available: bool
    health_state: str = "MISSING"
    status_message: Optional[str] = None
    row_count: int = 0
    columns: List[str] = Field(default_factory=list)
    last_modified: Optional[str] = None
    analysis_executed_at: Optional[str] = None
    stale: bool = False
    error: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    project_root_name: str
    sources_available: int
    sources_total: int


class WarningItem(BaseModel):
    level: str
    code: str
    message: str
    context: Dict[str, Any] = Field(default_factory=dict)


class OverviewKpis(BaseModel):
    total_discovered_drivers: int = 0
    running_drivers: int = 0
    stopped_drivers: int = 0
    drivers_with_valid_sha256: int = 0
    drivers_with_missing_or_invalid_sha256: int = 0
    drivers_with_missing_files: int = 0
    total_unique_cves: int = 0
    total_cve_records: int = 0
    validated_unique_cves: int = 0
    potential_cve_driver_matches: int = 0
    confirmed_driver_vulnerabilities: int = 0
    potential_blocklist_matches: int = 0
    drivers_requiring_manual_review: int = 0
    drivers_with_incomplete_evidence: int = 0
    nvd_candidate_records: int = 0
    cve_evidence_records: int = 0
    driver_level_evidence_records: int = 0
    drivers_requiring_investigation: int = 0


class ChartPoint(BaseModel):
    name: str
    value: int


class OverviewResponse(BaseModel):
    kpis: OverviewKpis
    charts: Dict[str, List[ChartPoint]]
    metric_availability: Dict[str, bool] = Field(default_factory=dict)
    risk_distribution: Dict[str, Any] = Field(default_factory=dict)
    blocklist_overview: Dict[str, Any] = Field(default_factory=dict)
    cve_pipeline: Dict[str, Any] = Field(default_factory=dict)
    last_refreshed: Optional[str] = None
    data_sources: List[DataSourceStatus]
    monitoring_run: Optional[Dict[str, Any]] = None
    latest_monitoring_run: Optional[Dict[str, Any]] = None
    dashboard_data_source: str = "canonical"
    dashboard_data_message: Optional[str] = None
    warnings: List[WarningItem] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)


class PaginatedResponse(BaseModel):
    items: List[Dict[str, Any]]
    total: int
    page: int
    page_size: int
    total_pages: int


class DriverInventoryMetadata(BaseModel):
    data_source: str
    scan_status: str
    device: Optional[Dict[str, Any]] = None
    latest_scan: Optional[Dict[str, Any]] = None
    latest_attempt: Optional[Dict[str, Any]] = None
    last_successful_scan_at: Optional[str] = None
    summary: Dict[str, int] = Field(default_factory=dict)
    error: Optional[str] = None


class DriverInventoryPageResponse(PaginatedResponse, DriverInventoryMetadata):
    pass


class DriverInventoryResponse(DriverInventoryMetadata):
    drivers: List[Dict[str, Any]] = Field(default_factory=list)


class DriverDetailResponse(BaseModel):
    driver: Dict[str, Any]
    blocklist: Optional[Dict[str, Any]] = None
    risk: Optional[Dict[str, Any]] = None
    cve_records: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_records: List[Dict[str, Any]] = Field(default_factory=list)
    match_basis: str
    warnings: List[WarningItem] = Field(default_factory=list)


class DataStatusResponse(BaseModel):
    last_refreshed: Optional[str] = None
    sources: List[DataSourceStatus]
    monitoring_run: Optional[Dict[str, Any]] = None
    latest_monitoring_run: Optional[Dict[str, Any]] = None
    dashboard_data_source: str = "canonical"
    dashboard_data_message: Optional[str] = None
    warnings: List[WarningItem] = Field(default_factory=list)


class DashboardSnapshotResponse(BaseModel):
    dashboard_run: Optional[Dict[str, Any]] = None
    latest_run: Optional[Dict[str, Any]] = None
    source: str
    message: Optional[str] = None


class RefreshResponse(BaseModel):
    refreshed: bool
    last_refreshed: Optional[str] = None
    sources: List[DataSourceStatus]
    monitoring_run: Optional[Dict[str, Any]] = None
    latest_monitoring_run: Optional[Dict[str, Any]] = None
    dashboard_data_source: str = "canonical"
    dashboard_data_message: Optional[str] = None


class EvidenceMismatch(BaseModel):
    driver_name: str
    driver_sha256: str
    issue: str
    driver_level_cve_ids: List[str] = Field(default_factory=list)
    risk_cve_ids: List[str] = Field(default_factory=list)
    driver_level_records_found: int = 0
    risk_cve_records_found: int = 0
    risk_assessment: str = ""
    details: List[Dict[str, Any]] = Field(default_factory=list)


class EvidenceResponse(BaseModel):
    items: List[Dict[str, Any]]
    total: int
    page: int
    page_size: int
    total_pages: int
    mismatches: List[EvidenceMismatch] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)
