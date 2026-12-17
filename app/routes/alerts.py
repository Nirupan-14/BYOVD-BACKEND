from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.schemas.alerts import (
    AlertActionRequest,
    AlertDetailResponse,
    AlertHistoryResponse,
    AlertListResponse,
    AlertRecord,
    AlertSummaryResponse,
)
from app.services.alert_service import alert_service

router = APIRouter()


@router.get("/alerts", response_model=AlertListResponse)
def list_alerts(
    severity: str | None = None,
    category: str | None = None,
    status: str | None = None,
    driver: str | None = None,
    q: str | None = None,
    cve: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
):
    return alert_service.list_alerts(
        severity=severity,
        category=category,
        status=status,
        driver=driver,
        q=q,
        cve=cve,
        date_from=date_from,
        date_to=date_to,
        page=page,
        page_size=page_size,
    )


@router.get("/alerts/summary", response_model=AlertSummaryResponse)
def alerts_summary():
    return alert_service.summary()


@router.get("/alerts/history", response_model=AlertHistoryResponse)
def alerts_history(limit: int = Query(100, ge=1, le=500)):
    return alert_service.history(limit=limit)


@router.get("/alerts/{alert_id}", response_model=AlertDetailResponse)
def get_alert(alert_id: str):
    alert = alert_service.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return {"found": True, "alert": alert}


@router.patch("/alerts/{alert_id}/acknowledge", response_model=AlertRecord)
def acknowledge_alert(alert_id: str, payload: AlertActionRequest | None = None):
    alert = alert_service.acknowledge(alert_id, note=(payload.note if payload else None))
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return alert


@router.patch("/alerts/{alert_id}/resolve", response_model=AlertRecord)
def resolve_alert(alert_id: str, payload: AlertActionRequest | None = None):
    alert = alert_service.resolve(alert_id, note=(payload.note if payload else None))
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return alert
