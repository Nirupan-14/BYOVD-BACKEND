from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.services.device_blocklist_analysis import (
    BlocklistAnalysisFailed,
    BlocklistAnalysisInProgress,
    BlocklistNoInventory,
    BlocklistRequestError,
    BlocklistRunNotFound,
    BlocklistUnavailable,
    device_blocklist_analysis_service,
)


router = APIRouter()


def _raise_http_error(error: BlocklistRequestError) -> None:
    if isinstance(error, BlocklistRunNotFound):
        status_code = 404
    elif isinstance(error, (BlocklistNoInventory, BlocklistAnalysisInProgress)):
        status_code = 409
    elif isinstance(error, BlocklistAnalysisFailed):
        status_code = 502
    elif isinstance(error, BlocklistUnavailable):
        status_code = 503
    else:
        status_code = 500
    raise HTTPException(status_code=status_code, detail=str(error)) from error


@router.get("/blocklist")
def get_blocklist(
    q: str = "",
    status: str = "",
    company: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "Name",
    sort_dir: str = "asc",
):
    try:
        return device_blocklist_analysis_service.get_current(
            q=q,
            status=status,
            company=company,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except BlocklistRequestError as error:
        _raise_http_error(error)


@router.get("/blocklist/summary")
def get_blocklist_summary():
    try:
        data = device_blocklist_analysis_service.get_current(page=1, page_size=1)
    except BlocklistRequestError as error:
        _raise_http_error(error)
    return {
        key: data.get(key)
        for key in (
            "data_source",
            "analysis_status",
            "is_fresh",
            "device",
            "inventory_scan",
            "latest_analysis",
            "latest_attempt",
            "summary",
            "error",
            "interpretation_note",
        )
    }


@router.post("/blocklist/analyze")
def analyze_blocklist():
    try:
        return device_blocklist_analysis_service.analyze()
    except BlocklistRequestError as error:
        _raise_http_error(error)


@router.get("/blocklist/runs")
def get_blocklist_runs(limit: int = Query(50, ge=1, le=200)):
    try:
        return device_blocklist_analysis_service.list_runs(limit=limit)
    except BlocklistRequestError as error:
        _raise_http_error(error)


@router.get("/blocklist/runs/{run_id}")
def get_blocklist_run(
    run_id: str,
    q: str = "",
    status: str = "",
    company: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "Name",
    sort_dir: str = "asc",
):
    try:
        return device_blocklist_analysis_service.get_run(
            run_id,
            q=q,
            status=status,
            company=company,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except BlocklistRequestError as error:
        _raise_http_error(error)


@router.get("/blocklist/export")
def export_blocklist():
    try:
        content, filename = device_blocklist_analysis_service.export_current()
    except BlocklistRequestError as error:
        _raise_http_error(error)
    return StreamingResponse(
        iter([content]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
