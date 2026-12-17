from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.schemas.monitor import ComparisonHistoryResponse, ComparisonResponse
from app.services.comparison_service import ComparisonService

router = APIRouter()
comparison_service = ComparisonService()


@router.get("/monitor/comparisons/latest", response_model=ComparisonResponse)
def latest_comparison():
    result = comparison_service.latest_comparison()
    if not result.get("found") and result.get("status") not in {"not_enough_runs"}:
        raise HTTPException(status_code=404, detail=result.get("error") or result.get("message") or "Comparison not found.")
    return result


@router.get("/monitor/comparisons/history", response_model=ComparisonHistoryResponse)
def comparison_history(limit: int = Query(10, ge=1, le=100)):
    return comparison_service.history(limit=limit)


@router.get("/monitor/comparisons", response_model=ComparisonResponse)
def compare_runs(
    base_run_id: str = Query(..., description="Older/baseline run ID"),
    target_run_id: str = Query(..., description="Newer/target run ID"),
    driver: str | None = Query(None, description="Optional driver name or SHA256 filter"),
):
    result = comparison_service.compare_runs(base_run_id=base_run_id, target_run_id=target_run_id, driver_filter=driver)
    if not result.get("found"):
        status = result.get("status")
        code = 400 if status == "invalid_input" else 404
        raise HTTPException(status_code=code, detail=result.get("error") or "Comparison not found.")
    return result


@router.get("/monitor/comparisons/driver", response_model=ComparisonResponse)
def compare_driver(
    driver: str = Query(..., description="Driver name or SHA256"),
    base_run_id: str | None = None,
    target_run_id: str | None = None,
):
    result = comparison_service.compare_for_driver(driver=driver, base_run_id=base_run_id, target_run_id=target_run_id)
    if not result.get("found") and result.get("status") not in {"not_enough_runs"}:
        status = result.get("status")
        code = 400 if status == "invalid_input" else 404
        raise HTTPException(status_code=code, detail=result.get("error") or result.get("message") or "Comparison not found.")
    return result
