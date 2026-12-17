from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.schemas.integrations import EDRStatusResponse, EDRSyncResponse
from app.services.edr_integrations import EDRIntegrationError, edr_integration_service

router = APIRouter()


@router.get("/integrations/edr/status", response_model=EDRStatusResponse)
def edr_status():
    return edr_integration_service.status()


@router.post("/integrations/edr/{provider}/sync", response_model=EDRSyncResponse)
def edr_sync(provider: str, limit: int = Query(50, ge=1, le=100)):
    try:
        return edr_integration_service.sync(provider, limit=limit)
    except EDRIntegrationError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error
