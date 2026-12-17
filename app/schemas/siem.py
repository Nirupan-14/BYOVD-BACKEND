from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


class SIEMStatusResponse(BaseModel):
    enabled: bool
    configured: bool
    provider: Optional[str] = None
    state: Literal["DISABLED", "NOT_CONFIGURED", "ENABLED", "CONNECTED", "ERROR"]
    message: str
    last_delivery_at: Optional[str] = None
    pending_or_failed: int = 0


class SIEMForwardRequest(BaseModel):
    alert_id: str = Field(min_length=1, max_length=128)


class SIEMDeliveryResponse(BaseModel):
    delivery_id: str
    alert_id: str
    provider: str
    status: str
    attempts: int
    created_at: str
    updated_at: str
    message: str
    external_id: Optional[str] = None


class SIEMDeliveryListResponse(BaseModel):
    items: list[SIEMDeliveryResponse]
    total: int
