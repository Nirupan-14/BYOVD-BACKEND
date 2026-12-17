import re
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.services import analytics
from app.services.data_loader import df_records, norm_hash, store
from app.schemas.evidence_risk import (
    RiskAssessmentResponse,
    RiskAssessmentRunDetailResponse,
    RiskAssessmentRunListResponse,
    RiskAssessmentSummaryResponse,
    RiskDriverDetailResponse,
)
from app.services.device_evidence_risk import (
    DeviceEvidenceRiskService,
    EvidenceRiskError,
    RiskAssessmentBusy,
    RiskAssessmentUnavailable,
    RiskRunNotFound,
    device_evidence_risk_service,
)


router = APIRouter()


def _valid_sha256(value: object) -> str:
    digest = norm_hash(value)
    return digest if re.fullmatch(r"[0-9a-f]{64}", digest) else ""


def _service() -> DeviceEvidenceRiskService:
    return device_evidence_risk_service


def _raise_http_error(error: EvidenceRiskError) -> None:
    if isinstance(error, RiskRunNotFound):
        status_code = 404
    elif isinstance(error, RiskAssessmentBusy):
        status_code = 409
    elif isinstance(error, RiskAssessmentUnavailable):
        status_code = 503
    else:
        status_code = 503
    raise HTTPException(status_code=status_code, detail=str(error)) from error


def _project_risk_response(
    *,
    q: str,
    category: str,
    company: str,
    review: str,
    evidence_classification: str,
    page: int,
    page_size: int,
    sort_by: str,
    sort_dir: str,
) -> dict:
    source = store.get("risk")
    if not source.available:
        raise HTTPException(
            status_code=503,
            detail=f"{source.label} is unavailable: {source.error or 'source could not be read'}.",
        )
    if evidence_classification:
        raise HTTPException(
            status_code=422,
            detail="Evidence-classification filtering is not available in driver_risk_assessment.csv.",
        )

    raw = store.df("risk")
    evidence_source = store.get("driver_level")
    evidence_by_sha: dict[str, list[dict]] = {}
    if evidence_source.available:
        for evidence_row in df_records(store.df("driver_level")):
            digest = _valid_sha256(evidence_row.get("DriverSHA256") or evidence_row.get("SHA256"))
            if digest:
                evidence_by_sha.setdefault(digest, []).append(evidence_row)
    source_stale = next(
        (status.get("stale", False) for status in store.status_list() if status.get("key") == "risk"),
        False,
    )
    result = analytics.list_risk(
        q=q,
        category=category,
        company=company,
        review=review,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_dir=sort_dir,
        include_evidence_overlay=False,
    )
    linked_items = []
    for row in result["items"]:
        digest = _valid_sha256(row.get("SHA256") or row.get("DriverSHA256"))
        linked_records = evidence_by_sha.get(digest, []) if digest else []
        linked_items.append({
            **row,
            "LinkedDriverEvidenceRecords": [
                {**evidence_row, "EvidenceSourceFile": evidence_source.path.name}
                for evidence_row in linked_records
            ],
            "DriverEvidenceMatchBasis": (
                "SHA256" if linked_records else "MISSING_OR_INVALID_SHA256" if not digest else "NO_SHA256_MATCH"
            ),
        })
    result["items"] = linked_items
    all_rows = raw.to_dict(orient="records")
    all_categories = [str(row.get("RiskCategory") or "").strip().upper() for row in all_rows]
    summary = {
        "total_drivers_assessed": len(all_rows),
        "drivers_requiring_investigation": sum(value != "NO_DIRECT_RISK_SIGNAL_FOUND" for value in all_categories),
        "confirmed_vulnerable_drivers": sum(str(row.get("ConfirmedVulnerable") or "").strip().upper() == "YES" for row in all_rows),
        "drivers_requiring_human_review": sum(str(row.get("HumanReviewRequired") or "").strip().upper() == "YES" for row in all_rows),
        "critical_priority": all_categories.count("CRITICAL_INVESTIGATION_PRIORITY"),
        "high_priority": all_categories.count("HIGH_INVESTIGATION_PRIORITY"),
        "medium_priority": all_categories.count("MEDIUM_INVESTIGATION_PRIORITY"),
        "low_priority": sum(value.startswith("LOW") for value in all_categories),
        "incomplete_evidence": all_categories.count("INCOMPLETE_EVIDENCE"),
        "no_direct_risk_signal": all_categories.count("NO_DIRECT_RISK_SIGNAL_FOUND"),
    }
    warnings = []
    if source_stale:
        warnings.append("The dashboard CSV snapshot is stale; reload CSV data before relying on these records.")
    if raw.empty:
        warnings.append("driver_risk_assessment.csv is available but contains zero records.")
    if not evidence_source.available:
        warnings.append("driver_level_results.csv is unavailable; SHA256-linked driver evidence cannot be displayed.")
    warnings.extend(mismatch["issue"] for mismatch in analytics.get_evidence_mismatches())
    return {
        **result,
        "analysis_status": "success" if source.row_count else "empty",
        "is_fresh": not source_stale,
        "data_source": source.path.name,
        "source_scope": "project_csv",
        "source_file": source.path.name,
        "source_record_count": source.row_count,
        "last_refreshed": store.last_refreshed,
        "device": None,
        "inventory_scan": None,
        "latest_analysis": None,
        "latest_attempt": None,
        "summary": summary,
        "upstream": {
            "driver_level_evidence": {
                "available": evidence_source.available,
                "source_file": evidence_source.path.name,
                "record_count": evidence_source.row_count,
            },
        },
        "warnings": warnings,
        "interpretation_note": (
            "These rows come directly from driver_risk_assessment.csv. Risk categories prioritize investigation; "
            "they do not confirm vulnerability. No direct risk signal is not proof of safety."
        ),
    }


@router.get("/risk", response_model=RiskAssessmentResponse)
def get_risk(
    source: str = "current_device",
    q: str = "",
    category: str = "",
    company: str = "",
    signature: str = "",
    review: str = "",
    evidence_classification: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "RiskPriorityScore",
    sort_dir: str = "desc",
):
    if source == "project_csv":
        return _project_risk_response(
            q=q,
            category=category,
            company=company,
            review=review,
            evidence_classification=evidence_classification,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    if source != "current_device":
        raise HTTPException(status_code=422, detail="Source must be current_device or project_csv.")
    try:
        return _service().get_risk(
            q=q,
            category=category,
            company=company,
            signature=signature,
            review=review,
            evidence_classification=evidence_classification,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except EvidenceRiskError as error:
        _raise_http_error(error)


@router.get("/risk/summary", response_model=RiskAssessmentSummaryResponse)
def get_risk_summary():
    try:
        return _service().get_risk_summary()
    except EvidenceRiskError as error:
        _raise_http_error(error)


@router.post("/risk/assess", response_model=RiskAssessmentResponse)
def assess_risk():
    try:
        return _service().assess()
    except EvidenceRiskError as error:
        _raise_http_error(error)


@router.get("/risk/runs", response_model=RiskAssessmentRunListResponse)
def get_risk_runs(limit: int = Query(50, ge=1, le=200)):
    try:
        return _service().list_runs(limit=limit)
    except EvidenceRiskError as error:
        _raise_http_error(error)


@router.get("/risk/runs/{run_id}", response_model=RiskAssessmentRunDetailResponse)
def get_risk_run(
    run_id: str,
    q: str = "",
    category: str = "",
    company: str = "",
    review: str = "",
    evidence_classification: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "RiskPriorityScore",
    sort_dir: str = "desc",
):
    try:
        return _service().get_run(
            run_id,
            q=q,
            category=category,
            company=company,
            signature=signature,
            review=review,
            evidence_classification=evidence_classification,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except EvidenceRiskError as error:
        _raise_http_error(error)


@router.get("/risk/driver/{driver_id}", response_model=RiskDriverDetailResponse)
def get_risk_driver(driver_id: str):
    try:
        return _service().get_risk_driver(driver_id)
    except EvidenceRiskError as error:
        _raise_http_error(error)


@router.get("/risk/export")
def export_risk():
    try:
        content, filename = _service().export_risk()
    except EvidenceRiskError as error:
        _raise_http_error(error)
    return StreamingResponse(
        iter([content]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
