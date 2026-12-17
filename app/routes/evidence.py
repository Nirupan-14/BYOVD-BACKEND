from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.services import analytics
from app.services.data_loader import df_records, norm_hash, norm_name, store
from app.schemas.evidence_risk import (
    DriverEvidenceDetailResponse,
    DriverEvidenceResponse,
    DriverEvidenceSummaryResponse,
)
from app.services.device_evidence_risk import (
    DeviceEvidenceRiskService,
    EvidenceRiskError,
    device_evidence_risk_service,
)


router = APIRouter()


def _service() -> DeviceEvidenceRiskService:
    return device_evidence_risk_service


def _project_classification(assessment: str) -> str:
    value = assessment.strip().upper()
    if "SAME_COMPONENT" in value or "SAME_DRIVER_COMPONENT" in value:
        return "DRIVER_LEVEL_EVIDENCE"
    if "PRODUCT_LEVEL" in value or "PRODUCT_MATCH" in value:
        return "PRODUCT_LEVEL_MATCH"
    if "VENDOR_LEVEL" in value or "VENDOR_MATCH" in value:
        return "VENDOR_LEVEL_MATCH"
    if "DIFFERENT_COMPONENT" in value:
        return "DIFFERENT_COMPONENT_MATCH"
    if "NO_RELEVANT_MATCH" in value:
        return "NO_RELEVANT_MATCH"
    return "INSUFFICIENT_EVIDENCE"


def _valid_sha256(value: object) -> str:
    digest = norm_hash(value)
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        return ""
    return digest


def _project_blocklist_record(row: dict, blocklist_rows: list[dict], blocklist_available: bool) -> dict:
    digest = _valid_sha256(row.get("DriverSHA256") or row.get("SHA256"))
    if not blocklist_available or not digest:
        return {
            "BlocklistMatch": "UNKNOWN",
            "BlocklistAssessment": "BLOCKLIST_EVIDENCE_UNAVAILABLE",
            "MatchedRuleID": "",
            "MatchedFriendlyName": "",
        }
    matches = [
        item for item in blocklist_rows
        if norm_hash(item.get("SHA256")) == digest
    ]
    if not matches:
        return {
            "BlocklistMatch": "UNKNOWN",
            "BlocklistAssessment": "BLOCKLIST_RECORD_NOT_FOUND",
            "MatchedRuleID": "",
            "MatchedFriendlyName": "",
        }
    statuses = [str(item.get("AnalysisStatus") or "").upper() for item in matches]
    has_match = any(
        "MATCH" in status and not any(token in status for token in ("NO_", "MISSING", "INVALID"))
        for status in statuses
    )
    return {
        "BlocklistMatch": "YES" if has_match else ("NO" if any("NO_" in status or "NO_MATCH" in status for status in statuses) else "UNKNOWN"),
        "BlocklistAssessment": "; ".join(status for status in statuses if status) or "BLOCKLIST_STATUS_UNKNOWN",
        "MatchedRuleID": " ; ".join(dict.fromkeys(str(item.get("MatchedRuleID") or "") for item in matches if item.get("MatchedRuleID"))),
        "MatchedFriendlyName": " ; ".join(dict.fromkeys(str(item.get("MatchedFriendlyName") or "") for item in matches if item.get("MatchedFriendlyName"))),
    }


def _project_evidence_response(
    *,
    q: str,
    classification: str,
    validation: str,
    blocklist: str,
    page: int,
    page_size: int,
    sort_by: str,
    sort_dir: str,
) -> dict:
    source = store.get("driver_level")
    if not source.available:
        raise HTTPException(
            status_code=503,
            detail=f"{source.label} is unavailable: {source.error or 'source could not be read'}.",
        )
    if blocklist:
        raise HTTPException(
            status_code=422,
            detail="Blocklist filtering is not available in the driver-level CSV view; select current-device evidence for same-scan filters.",
        )

    raw = store.df("driver_level")
    source_stale = next(
        (status.get("stale", False) for status in store.status_list() if status.get("key") == "driver_level"),
        False,
    )
    blocklist_source = store.get("blocklist")
    blocklist_rows = df_records(store.df("blocklist")) if blocklist_source.available else []
    result = analytics.list_evidence(
        q=q,
        assessment=classification,
        validation=validation,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    items = []
    for raw_row in result["items"]:
        row = dict(raw_row)
        name = str(row.get("DriverName") or row.get("Name") or "")
        digest = str(row.get("DriverSHA256") or row.get("SHA256") or "")
        assessment = str(row.get("DriverLevelAssessment") or row.get("EvidenceAssessment") or "")
        category = _project_classification(assessment)
        missing_fields = [
            field for field in ("OriginalFilename", "FileVersion", "CompanyName", "ProductName")
            if not str(row.get(field) or "").strip()
        ]
        blocklist_result = _project_blocklist_record(row, blocklist_rows, blocklist_source.available)
        items.append({
            **row,
            "Name": name,
            "DisplayName": row.get("DisplayName") or name,
            "SHA256": digest,
            "CVEIDs": row.get("CVE_ID") or "",
            "CVESeverity": row.get("Severity") or row.get("NVD_Severity") or "",
            "EvidenceClassification": category,
            "EvidenceClassifications": [category] + (["MISSING_METADATA"] if missing_fields else []            ) + (
                ["MISSING_OR_INVALID_SHA256"] if not _valid_sha256(digest) else []
            ) + (["BLOCKLIST_HASH_MATCH"] if blocklist_result["BlocklistMatch"] == "YES" else []),
            "EvidenceStatus": assessment or str(row.get("EvidenceAssessment") or "ASSESSMENT_UNAVAILABLE"),
            "EvidenceExplanation": row.get("DriverLevelEvidenceNote") or row.get("EvidenceNote") or "",
            "ValidationStatus": row.get("ValidationStatus") or row.get("ApplicabilityStatus") or "",
            "HumanReviewRequired": row.get("HumanReviewRequired") or "UNKNOWN",
            "MissingMetadata": bool(missing_fields),
            "MissingMetadataFields": missing_fields,
            "BlocklistRecords": [],
            **blocklist_result,
        })

    all_rows = df_records(raw)
    identities = {
        _valid_sha256(row.get("DriverSHA256") or row.get("SHA256"))
        or norm_name(row.get("DriverName") or row.get("Name"))
        for row in all_rows
    } - {""}
    blocklist_matches = set()
    missing_hashes = set()
    missing_metadata = set()
    for row in all_rows:
        identity = (
            _valid_sha256(row.get("DriverSHA256") or row.get("SHA256"))
            or norm_name(row.get("DriverName") or row.get("Name"))
        )
        if not identity:
            continue
        blocklist_result = _project_blocklist_record(row, blocklist_rows, blocklist_source.available)
        if blocklist_result["BlocklistMatch"] == "YES":
            blocklist_matches.add(identity)
        digest = _valid_sha256(row.get("DriverSHA256") or row.get("SHA256"))
        if not digest:
            missing_hashes.add(identity)
        if any(not str(row.get(field) or "").strip() for field in ("OriginalFilename", "FileVersion", "CompanyName", "ProductName")):
            missing_metadata.add(identity)
    summary = {
        "total_drivers": len(identities),
        "drivers_with_evidence": len(identities),
        "driver_level_evidence": sum(
            _project_classification(str(row.get("DriverLevelAssessment") or "")) == "DRIVER_LEVEL_EVIDENCE"
            for row in all_rows
        ),
        "product_level_matches": sum(
            _project_classification(str(row.get("DriverLevelAssessment") or "")) == "PRODUCT_LEVEL_MATCH"
            for row in all_rows
        ),
        "vendor_level_matches": sum(
            _project_classification(str(row.get("DriverLevelAssessment") or "")) == "VENDOR_LEVEL_MATCH"
            for row in all_rows
        ),
        "different_component_matches": sum(
            _project_classification(str(row.get("DriverLevelAssessment") or "")) == "DIFFERENT_COMPONENT_MATCH"
            for row in all_rows
        ),
        "insufficient_evidence": sum(
            _project_classification(str(row.get("DriverLevelAssessment") or "")) == "INSUFFICIENT_EVIDENCE"
            for row in all_rows
        ),
        "no_relevant_matches": sum(
            _project_classification(str(row.get("DriverLevelAssessment") or "")) == "NO_RELEVANT_MATCH"
            for row in all_rows
        ),
        "missing_metadata": len(missing_metadata),
        "missing_or_invalid_sha256": len(missing_hashes),
        "blocklist_hash_matches": len(blocklist_matches),
    }
    warnings = []
    if source_stale:
        warnings.append("The dashboard CSV snapshot is stale; reload CSV data before relying on these records.")
    if raw.empty:
        warnings.append("driver_level_results.csv is available but contains zero records.")
    mismatches = analytics.get_evidence_mismatches()
    warnings.extend(mismatch["issue"] for mismatch in mismatches)
    return {
        **result,
        "items": items,
        "data_source": source.path.name,
        "source_scope": "project_csv",
        "source_file": source.path.name,
        "source_record_count": source.row_count,
        "last_refreshed": store.last_refreshed,
        "assessment_options": sorted({
            str(value).strip() for value in raw.get("DriverLevelAssessment", [])
            if str(value).strip()
        }),
        "analysis_status": "success" if source.row_count else "empty",
        "is_fresh": not source_stale,
        "device": None,
        "inventory_scan": None,
        "blocklist_analysis": {
            "available": blocklist_source.available,
            "source_file": blocklist_source.path.name,
        },
        "cve_analysis": None,
        "summary": summary,
        "warnings": warnings,
        "notes": [
            "Rows are read from driver_level_results.csv. Each row is a driver/CVE assessment record, not a distinct driver count.",
            "Driver name, SHA256, CVE ID, and assessment fields are preserved from the source record.",
            "Product-level and different-component assessments require human review and do not confirm driver vulnerability.",
        ],
    }


@router.get("/evidence", response_model=DriverEvidenceResponse)
def get_evidence(
    source: str = "current_device",
    q: str = "",
    classification: str = "",
    assessment: str = "",
    validation: str = "",
    blocklist: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "Name",
    sort_dir: str = "asc",
):
    if source == "project_csv":
        return _project_evidence_response(
            q=q,
            classification=classification or assessment,
            validation=validation,
            blocklist=blocklist,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    if source != "current_device":
        raise HTTPException(status_code=422, detail="Source must be current_device or project_csv.")
    try:
        return _service().get_evidence(
            q=q,
            classification=classification or assessment,
            validation=validation,
            blocklist=blocklist,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except EvidenceRiskError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@router.get("/evidence/summary", response_model=DriverEvidenceSummaryResponse)
def get_evidence_summary():
    try:
        data = _service().get_evidence(page=1, page_size=1)
        return {key: value for key, value in data.items() if key not in {"items", "total", "page", "page_size", "total_pages"}}
    except EvidenceRiskError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@router.get("/evidence/driver/{driver_id}", response_model=DriverEvidenceDetailResponse)
def get_driver_evidence(driver_id: str):
    try:
        return _service().get_driver_evidence(driver_id)
    except EvidenceRiskError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@router.get("/evidence/export")
def export_evidence():
    try:
        content, filename = _service().export_evidence()
    except EvidenceRiskError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    return StreamingResponse(
        iter([content]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
