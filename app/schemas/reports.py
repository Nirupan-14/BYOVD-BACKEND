from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator


ReportType = Literal[
    "executive_summary",
    "driver_inventory",
    "microsoft_blocklist",
    "nvd_cve_analysis",
    "driver_level_evidence",
    "risk_assessment",
    "monitoring_history",
    "alerts_notifications",
    "driver_investigation",
]


class ReportRequest(BaseModel):
    report_type: ReportType
    driver_identifier: Optional[str] = Field(default=None, max_length=256)

    @field_validator("driver_identifier")
    @classmethod
    def validate_driver_identifier(cls, value: Optional[str]) -> Optional[str]:
        if value is not None:
            value = value.strip()
            if not value:
                return None
            if any(ord(char) < 32 for char in value):
                raise ValueError("Driver identifier must not contain control characters.")
        return value
