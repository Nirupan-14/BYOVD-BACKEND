from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class EDRProviderStatus(BaseModel):
    provider: str
    display_name: str
    state: Literal["DISABLED", "NOT_CONFIGURED", "ENABLED", "CONNECTED", "ERROR"]
    enabled: bool
    configured: bool
    connected: bool
    message: str
    last_synced_at: Optional[str] = None


class EDRStatusResponse(BaseModel):
    providers: List[EDRProviderStatus]


class EDRSyncResponse(BaseModel):
    provider: str
    state: Literal["CONNECTED"]
    synced_at: str
    devices: List[Dict[str, Any]] = Field(default_factory=list)
    alerts: List[Dict[str, Any]] = Field(default_factory=list)
    devices_retrieved: int = 0
    alerts_retrieved: int = 0
    truncated: bool = False
    message: str
