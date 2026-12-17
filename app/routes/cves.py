from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.services.device_cve_analysis import (
    CveAnalysisFailed,
    CveAnalysisInProgress,
    CveAnalysisNoInventory,
    CveAnalysisRequestError,
    CveAnalysisUnavailable,
    CveRunNotFound,
    device_cve_analysis_service,
)


router = APIRouter()


def _raise_http_error(error: CveAnalysisRequestError) -> None:
    if isinstance(error, CveRunNotFound):
        status_code = 404
    elif isinstance(error, (CveAnalysisNoInventory, CveAnalysisInProgress)):
        status_code = 409
    elif isinstance(error, CveAnalysisFailed):
        status_code = 502
    elif isinstance(error, CveAnalysisUnavailable):
        status_code = 503
    else:
        status_code = 500
    raise HTTPException(status_code=status_code, detail=str(error)) from error


@router.get("/cves")
def get_cves(
    q: str = "",
    severity: str = "",
    driver: str = "",
    validation: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "CVSSScore",
    sort_dir: str = "desc",
):
    try:
        return device_cve_analysis_service.get_current(
            q=q or driver,
            severity=severity,
            validation=validation,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except CveAnalysisRequestError as error:
        _raise_http_error(error)


@router.get("/cves/summary")
def get_cve_summary():
    try:
        data = device_cve_analysis_service.get_current(page=1, page_size=1)
    except CveAnalysisRequestError as error:
        _raise_http_error(error)
    return {
        key: data.get(key)
        for key in (
            "data_source",
            "analysis_status",
            "is_fresh",
            "device",
            "inventory_scan",
            "results_inventory_scan_id",
            "latest_analysis",
            "latest_attempt",
            "last_successful_analysis_at",
            "summary",
            "coverage",
            "cache_info",
            "error",
            "interpretation_note",
        )
    }


@router.post("/cves/analyze")
def analyze_cves():
    try:
        return device_cve_analysis_service.analyze()
    except CveAnalysisRequestError as error:
        _raise_http_error(error)


@router.get("/cves/runs")
def get_cve_runs(limit: int = Query(50, ge=1, le=200)):
    try:
        return device_cve_analysis_service.list_runs(limit=limit)
    except CveAnalysisRequestError as error:
        _raise_http_error(error)


@router.get("/cves/runs/{run_id}")
def get_cve_run(
    run_id: str,
    q: str = "",
    severity: str = "",
    validation: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "CVSSScore",
    sort_dir: str = "desc",
):
    try:
        return device_cve_analysis_service.get_run(
            run_id,
            q=q,
            severity=severity,
            validation=validation,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except CveAnalysisRequestError as error:
        _raise_http_error(error)


@router.get("/cves/driver/{driver_id}")
def get_driver_cve_evidence(driver_id: str):
    try:
        return device_cve_analysis_service.get_driver_evidence(driver_id)
    except CveAnalysisRequestError as error:
        _raise_http_error(error)


@router.get("/cves/export")
def export_cves():
    try:
        content, filename = device_cve_analysis_service.export_current()
    except CveAnalysisRequestError as error:
        _raise_http_error(error)
    return StreamingResponse(
        iter([content]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
