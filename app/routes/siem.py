from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.schemas.siem import SIEMDeliveryListResponse, SIEMDeliveryResponse, SIEMForwardRequest, SIEMStatusResponse
from app.services.alert_service import alert_service
from app.services.siem_integrations import SIEMIntegrationError, siem_integration_service

router = APIRouter()


@router.get("/integrations/siem/status", response_model=SIEMStatusResponse)
def siem_status():
    try:
        return siem_integration_service.status()
    except SIEMIntegrationError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@router.post("/integrations/siem/forward", response_model=SIEMDeliveryResponse)
def siem_forward(payload: SIEMForwardRequest):
    alert = alert_service.get_alert(payload.alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    try:
        return siem_integration_service.forward(alert)
    except SIEMIntegrationError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error


@router.get("/integrations/siem/deliveries", response_model=SIEMDeliveryListResponse)
def siem_deliveries(limit: int = Query(50, ge=1, le=200)):
    try:
        return siem_integration_service.history(limit=limit)
    except SIEMIntegrationError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
