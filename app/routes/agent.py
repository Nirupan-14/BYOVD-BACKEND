from __future__ import annotations

import hmac
from typing import Any, Dict, Optional

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app.config import AGENT_INGEST_KEY
from app.services.agent_ingest_service import agent_ingest_service

router = APIRouter()


class AgentInventoryIngestRequest(BaseModel):
    device: Dict[str, Any] = Field(default_factory=dict)
    scan: Dict[str, Any] = Field(default_factory=dict)
    drivers: list[Dict[str, Any]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class AgentAnalysisIngestRequest(BaseModel):
    device: Dict[str, Any] = Field(default_factory=dict)
    analysis_kind: str = Field(..., description="blocklist|cve|risk|evidence")
    run: Dict[str, Any] = Field(default_factory=dict)
    result: Dict[str, Any] = Field(default_factory=dict)


def _require_agent_token(x_byovd_agent_token: Optional[str]) -> None:
    configured = (AGENT_INGEST_KEY or "").strip()
    if not configured:
        raise HTTPException(status_code=503, detail="Agent ingestion is not configured. Set BYOVD_AGENT_TOKEN on the backend.")
    provided = (x_byovd_agent_token or "").strip()
    if not provided or not hmac.compare_digest(provided, configured):
        raise HTTPException(status_code=401, detail="Invalid agent ingestion token.")


@router.post("/agent/ingest/inventory")
def ingest_inventory(payload: AgentInventoryIngestRequest, x_byovd_agent_token: Optional[str] = Header(default=None)):
    _require_agent_token(x_byovd_agent_token)
    try:
        return agent_ingest_service.ingest_inventory(payload.model_dump())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.post("/agent/ingest/analysis")
def ingest_analysis(payload: AgentAnalysisIngestRequest, x_byovd_agent_token: Optional[str] = Header(default=None)):
    _require_agent_token(x_byovd_agent_token)
    try:
        return agent_ingest_service.ingest_analysis(payload.model_dump())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.get("/agent/status")
def agent_status(x_byovd_agent_token: Optional[str] = Header(default=None)):
    _require_agent_token(x_byovd_agent_token)
    return agent_ingest_service.status()
