from __future__ import annotations

from typing import Any, Dict, List, Optional, Literal
from pydantic import BaseModel, Field, field_validator


class ChatTurn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., max_length=2000)


class AIChatRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=4000)
    driver: Optional[str] = Field(default=None, max_length=256)
    sha256: Optional[str] = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    cve_id: Optional[str] = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,7}$", min_length=13, max_length=16)
    alert_id: Optional[str] = Field(default=None, max_length=128)
    history: List[ChatTurn] = Field(default_factory=list, max_length=8)

    @field_validator("driver", "alert_id")
    @classmethod
    def reject_control_characters(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and any(ord(char) < 32 for char in value):
            raise ValueError("Field must not contain control characters.")
        return value


class AIInvestigateRequest(BaseModel):
    driver: Optional[str] = Field(default=None, max_length=256)
    sha256: Optional[str] = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    cve_id: Optional[str] = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,7}$", min_length=13, max_length=16)
    question: Optional[str] = Field(default=None, max_length=4000)
    history: List[ChatTurn] = Field(default_factory=list, max_length=8)

    @field_validator("driver")
    @classmethod
    def reject_control_characters(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and any(ord(char) < 32 for char in value):
            raise ValueError("Driver identifier must not contain control characters.")
        return value


class AIReportRequest(BaseModel):
    driver: Optional[str] = Field(default=None, max_length=256)
    sha256: Optional[str] = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    cve_id: Optional[str] = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,7}$", min_length=13, max_length=16)
    report_type: str = Field(default="driver_investigation", max_length=64)
    question: Optional[str] = Field(default=None, max_length=4000)
    history: List[ChatTurn] = Field(default_factory=list, max_length=8)

    @field_validator("driver")
    @classmethod
    def reject_control_characters(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and any(ord(char) < 32 for char in value):
            raise ValueError("Driver identifier must not contain control characters.")
        return value


class AIEvidenceItem(BaseModel):
    source: str
    label: str
    record: Dict[str, Any] = Field(default_factory=dict)
    source_file: Optional[str] = None
    source_last_modified: Optional[str] = None
    driver_name: Optional[str] = None
    sha256: Optional[str] = None
    cve_id: Optional[str] = None
    assessment_status: Optional[str] = None
    evidence_limitation: List[str] = Field(default_factory=list)
    human_review_required: bool = True


class AICitation(BaseModel):
    source: str
    ref: str
    note: str = ""


class AIResponse(BaseModel):
    answer: str
    evidence: List[AIEvidenceItem] = Field(default_factory=list)
    citations: List[AICitation] = Field(default_factory=list)
    driver: Optional[Dict[str, Any]] = None
    cves: List[Dict[str, Any]] = Field(default_factory=list)
    risk: Optional[Dict[str, Any]] = None
    blocklist: Optional[Dict[str, Any]] = None
    limitations: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    human_review_required: bool = True
    provider: str
    model: str
    mode: str
    grounded: bool = True


class AIStatusResponse(BaseModel):
    provider: str
    model: str
    configured: bool
    enabled: bool
    base_url: str
    message: str
