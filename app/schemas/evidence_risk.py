from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.response_models import PaginatedResponse


class DriverEvidenceSummary(BaseModel):
    total_drivers: int = 0
    drivers_with_evidence: int = 0
    driver_level_evidence: int = 0
    product_level_matches: int = 0
    vendor_level_matches: int = 0
    different_component_matches: int = 0
    insufficient_evidence: int = 0
    no_relevant_matches: int = 0
    missing_metadata: int = 0
    missing_or_invalid_sha256: int = 0
    blocklist_hash_matches: int = 0


class DriverEvidenceResponse(PaginatedResponse):
    data_source: str
    source_scope: Optional[str] = None
    source_file: Optional[str] = None
    source_record_count: Optional[int] = None
    last_refreshed: Optional[str] = None
    assessment_options: List[str] = Field(default_factory=list)
    analysis_status: str
    is_fresh: bool
    device: Optional[Dict[str, Any]] = None
    inventory_scan: Optional[Dict[str, Any]] = None
    blocklist_analysis: Optional[Dict[str, Any]] = None
    cve_analysis: Optional[Dict[str, Any]] = None
    summary: DriverEvidenceSummary
    warnings: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)


class DriverEvidenceSummaryResponse(BaseModel):
    data_source: str
    analysis_status: str
    is_fresh: bool
    device: Optional[Dict[str, Any]] = None
    inventory_scan: Optional[Dict[str, Any]] = None
    blocklist_analysis: Optional[Dict[str, Any]] = None
    cve_analysis: Optional[Dict[str, Any]] = None
    summary: DriverEvidenceSummary
    warnings: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)


class DriverEvidenceDetailResponse(BaseModel):
    found: bool
    driver_id: str
    items: List[Dict[str, Any]] = Field(default_factory=list)
    total: int
    analysis_status: str
    is_fresh: bool
    device: Optional[Dict[str, Any]] = None
    inventory_scan: Optional[Dict[str, Any]] = None
    blocklist_analysis: Optional[Dict[str, Any]] = None
    cve_analysis: Optional[Dict[str, Any]] = None
    warnings: List[str] = Field(default_factory=list)


class RiskAssessmentSummary(BaseModel):
    total_drivers_assessed: int = 0
    drivers_requiring_investigation: int = 0
    confirmed_vulnerable_drivers: int = 0
    drivers_requiring_human_review: int = 0
    critical_priority: int = 0
    high_priority: int = 0
    medium_priority: int = 0
    low_priority: int = 0
    incomplete_evidence: int = 0
    no_direct_risk_signal: int = 0


class RiskAssessmentResponse(PaginatedResponse):
    analysis_status: str
    is_fresh: bool
    data_source: str
    source_scope: Optional[str] = None
    source_file: Optional[str] = None
    source_record_count: Optional[int] = None
    last_refreshed: Optional[str] = None
    device: Optional[Dict[str, Any]] = None
    inventory_scan: Optional[Dict[str, Any]] = None
    latest_analysis: Optional[Dict[str, Any]] = None
    latest_attempt: Optional[Dict[str, Any]] = None
    summary: Optional[RiskAssessmentSummary] = None
    upstream: Dict[str, Any] = Field(default_factory=dict)
    warnings: List[str] = Field(default_factory=list)
    interpretation_note: str


class RiskAssessmentSummaryResponse(BaseModel):
    analysis_status: str
    is_fresh: bool
    data_source: str
    device: Optional[Dict[str, Any]] = None
    inventory_scan: Optional[Dict[str, Any]] = None
    latest_analysis: Optional[Dict[str, Any]] = None
    latest_attempt: Optional[Dict[str, Any]] = None
    summary: Optional[RiskAssessmentSummary] = None
    upstream: Dict[str, Any] = Field(default_factory=dict)
    warnings: List[str] = Field(default_factory=list)
    interpretation_note: str


class RiskAssessmentRunListResponse(BaseModel):
    device: Optional[Dict[str, Any]] = None
    items: List[Dict[str, Any]] = Field(default_factory=list)
    total: int


class RiskAssessmentRunDetailResponse(PaginatedResponse):
    run: Dict[str, Any]
    is_current_inventory: bool


class RiskDriverDetailResponse(BaseModel):
    found: bool
    driver_id: str
    items: List[Dict[str, Any]] = Field(default_factory=list)
    total: int
    analysis_status: str
    is_fresh: bool
    latest_analysis: Optional[Dict[str, Any]] = None
    warnings: List[str] = Field(default_factory=list)
