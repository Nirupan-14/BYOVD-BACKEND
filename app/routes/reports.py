from __future__ import annotations

import io
import json
import re
from typing import Any, Dict, List

import pandas as pd
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response, StreamingResponse

from app.schemas.reports import ReportRequest
from app.services.analytics import get_driver
from app.services.data_loader import store
from app.services.report_service import REPORTS, build_report, report_csv, report_pdf, safe_report_filename

router = APIRouter()

REPORT_SOURCES = {
    "drivers": "drivers_enriched",
    "blocklist": "blocklist",
    "cves": "applicability",
    "risk": "risk",
    "evidence": "driver_level",
}


def _csv_response(df: pd.DataFrame, filename: str) -> StreamingResponse:
    buf = io.StringIO()
    df.to_csv(buf, index=False)
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _build_report(payload: ReportRequest) -> Dict[str, Any]:
    try:
        return build_report(payload.report_type, payload.driver_identifier)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/reports/types")
def report_types():
    return [{"id": key, "title": value["title"], "requires_driver": key == "driver_investigation"} for key, value in REPORTS.items()]


@router.post("/reports/generate")
def generate_report(payload: ReportRequest):
    return _build_report(payload)


@router.post("/reports/export")
def export_generated_report(
    payload: ReportRequest,
    format: str = Query(..., pattern="^(csv|json|pdf)$"),
):
    report = _build_report(payload)
    filename = safe_report_filename(report, format)
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if format == "csv":
        return Response(content=report_csv(report), media_type="text/csv; charset=utf-8", headers=headers)
    if format == "json":
        return Response(content=json.dumps(report, ensure_ascii=False, indent=2), media_type="application/json", headers=headers)
    return Response(content=report_pdf(report), media_type="application/pdf", headers=headers)


@router.get("/reports/export")
def export_report(source: str = Query(..., description="drivers|blocklist|cves|risk|evidence")):
    key = REPORT_SOURCES.get(source)
    if not key:
        raise HTTPException(status_code=400, detail="Unknown report source")
    df = store.df(key)
    # fallback for cves
    if source == "cves" and df.empty:
        df = store.df("validated_cve")
    if source == "cves" and df.empty:
        df = store.df("nvd")
    if source == "drivers" and df.empty:
        df = store.df("drivers")
    return _csv_response(df, f"byovd_{source}.csv")


@router.get("/reports/driver/{driver_id}")
def export_driver_report(driver_id: str):
    data = get_driver(driver_id)
    if not data:
        raise HTTPException(status_code=404, detail="Driver not found")
    # flatten into sections as a simple CSV report
    rows: List[Dict[str, Any]] = []
    def add(section: str, record: Dict[str, Any]):
        for k, v in record.items():
            rows.append({"Section": section, "Field": k, "Value": v})
    add("Driver", data["driver"])
    if data.get("blocklist"):
        add("Blocklist", data["blocklist"])
    if data.get("risk"):
        add("RiskAssessment", data["risk"])
    for i, r in enumerate(data.get("cve_records", []), start=1):
        add(f"CVE_{i}", r)
    for i, r in enumerate(data.get("cve_evidence_records", []), start=1):
        add(f"CVE_Evidence_{i}", r)
    for i, r in enumerate(data.get("evidence_records", []), start=1):
        add(f"Evidence_{i}", r)
    if not rows:
        rows = [{"Section": "Report", "Field": "Status", "Value": "No data"}]
    df = pd.DataFrame(rows)
    name = re.sub(r"[^a-zA-Z0-9._-]", "_", str(data["driver"].get("Name") or "driver"))[:80] or "driver"
    return _csv_response(df, f"byovd_driver_report_{name}.csv")
