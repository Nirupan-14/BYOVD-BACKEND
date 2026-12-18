from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import logging
import re
import threading
import uuid
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import PROJECT_ROOT, RESEARCH_ENGINE_ROOT
from app.services.device_blocklist_analysis import (
    BlocklistRequestError,
    DeviceBlocklistAnalysisService,
    device_blocklist_analysis_service,
)
from app.services.device_cve_analysis import (
    CveAnalysisRequestError,
    DeviceCveAnalysisService,
    device_cve_analysis_service,
)
from app.services.device_driver_inventory import (
    DeviceDriverInventoryService,
    device_driver_inventory_service,
)


logger = logging.getLogger(__name__)
DEVICE_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
RISK_ENGINE_PATH = RESEARCH_ENGINE_ROOT / "vulnerability-analysis" / "risk-assessment" / "risk_engine.py"

_risk_engine = None
_risk_engine_load_error: Optional[str] = None
try:
    _risk_engine_spec = importlib.util.spec_from_file_location("byovd_device_risk_engine", RISK_ENGINE_PATH)
    if _risk_engine_spec is None or _risk_engine_spec.loader is None:
        raise RuntimeError(f"Risk engine script not found: {RISK_ENGINE_PATH}")
    _risk_engine = importlib.util.module_from_spec(_risk_engine_spec)
    _risk_engine_spec.loader.exec_module(_risk_engine)
except Exception as e:  # pragma: no cover - defensive for missing/partial deployments
    _risk_engine_load_error = str(e)
    logger.error("BYOVD risk engine unavailable: %s", _risk_engine_load_error)


class EvidenceRiskError(RuntimeError):
    pass


class RiskAssessmentBusy(EvidenceRiskError):
    pass


class RiskAssessmentUnavailable(EvidenceRiskError):
    pass


class RiskRunNotFound(EvidenceRiskError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clean(value: Any) -> str:
    return str(value or "").strip()


def _sha256(value: Any) -> str:
    digest = _clean(value).replace(" ", "").lower()
    return digest if SHA256_PATTERN.fullmatch(digest) else ""


def _cve_id(value: Any) -> str:
    identifier = _clean(value)
    return identifier if CVE_ID_PATTERN.fullmatch(identifier) else ""


def _normalized_name(value: Any) -> str:
    return _clean(value).casefold()


def _unique(values: List[Any]) -> List[str]:
    return list(dict.fromkeys(_clean(value) for value in values if _clean(value)))


def _public_upstream_manifest(manifest: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if manifest is None:
        return None
    fields = (
        "run_id", "status", "started_at", "completed_at", "inventory_scan_id",
        "inventory_scan_completed_at", "summary", "result_count", "data_source",
        "validation_status",
    )
    return {key: manifest[key] for key in fields if key in manifest}


def _public_coverage(coverage: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(coverage, dict):
        return None
    fields = (
        "accounting_version", "status", "inventory_scan_id", "total_inventory_records",
        "row_outcome_counts", "driver_term_outcome_counts", "searched_driver_records",
        "partially_searched_driver_records", "not_searched_driver_records",
        "matched_driver_records", "searched_no_match_driver_records",
        "partially_searched_no_match_driver_records", "no_search_term_driver_records",
        "missing_metadata_driver_records", "analysis_failed_driver_records",
        "failed_search_driver_records", "missing_hash_driver_records",
        "incomplete_metadata_driver_records", "term_limit_driver_records",
        "network_request_limit_driver_records", "search_limit_reached",
        "network_request_limit_reached",
    )
    return {key: coverage[key] for key in fields if key in coverage}


def _read_csv(path: Path) -> List[Dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None:
            raise EvidenceRiskError(f"An analysis result has no CSV header: {path.name}.")
        return [
            {str(key): str(value or "").strip() for key, value in row.items() if key is not None}
            for row in reader
        ]


def _write_json_atomic(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    temporary.replace(path)


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _matches_identity(
    source: Dict[str, Any],
    driver: Dict[str, Any],
    hash_fields: Tuple[str, ...],
    name_fields: Tuple[str, ...],
) -> bool:
    driver_hash = _sha256(driver.get("SHA256") or driver.get("DriverSHA256"))
    source_hash = next((_sha256(source.get(field)) for field in hash_fields if _sha256(source.get(field))), "")
    if driver_hash:
        return bool(source_hash and source_hash == driver_hash)
    driver_name = _normalized_name(driver.get("Name") or driver.get("DriverName"))
    source_name = next(
        (_normalized_name(source.get(field)) for field in name_fields if _normalized_name(source.get(field))),
        "",
    )
    return bool(driver_name and source_name == driver_name)


def _match_rows(
    sources: List[Dict[str, Any]],
    driver: Dict[str, Any],
    hash_fields: Tuple[str, ...],
    name_fields: Tuple[str, ...],
) -> List[Dict[str, Any]]:
    return [
        row for row in sources
        if _matches_identity(row, driver, hash_fields, name_fields)
    ]


def _evidence_classification(rows: List[Dict[str, Any]], outcome: Optional[Dict[str, Any]]) -> str:
    classifications = {
        _clean(row.get("MatchClassification")).upper()
        for row in rows
        if _clean(row.get("MatchClassification"))
    }
    assessments = {
        _clean(row.get("DriverLevelAssessment")).upper()
        for row in rows
        if _clean(row.get("DriverLevelAssessment"))
    }
    if "DRIVER_LEVEL_EVIDENCE" in classifications or "SAME_COMPONENT_POTENTIAL_RELEVANCE_REQUIRES_REVIEW" in assessments:
        return "DRIVER_LEVEL_EVIDENCE"
    if "PRODUCT_LEVEL_MATCH" in classifications or "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED" in assessments:
        return "PRODUCT_LEVEL_MATCH"
    if "VENDOR_LEVEL_MATCH" in classifications:
        return "VENDOR_LEVEL_MATCH"
    if "DIFFERENT_COMPONENT_MATCH" in classifications or "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW" in assessments:
        return "DIFFERENT_COMPONENT_MATCH"
    if "INSUFFICIENT_EVIDENCE" in classifications:
        return "INSUFFICIENT_EVIDENCE"
    if "NO_RELEVANT_MATCH" in classifications:
        return "NO_RELEVANT_MATCH"
    if outcome and _clean(outcome.get("row_outcome")).upper() == "SEARCHED":
        return "NO_RELEVANT_MATCH"
    return "INSUFFICIENT_EVIDENCE"


def _blocklist_result(rows: List[Dict[str, Any]], has_hash: bool, is_fresh: bool) -> Dict[str, str]:
    if not is_fresh:
        return {
            "BlocklistMatch": "UNKNOWN",
            "BlocklistAssessment": "BLOCKLIST_ANALYSIS_UNAVAILABLE",
            "BlocklistEvidence": "No successful blocklist result is available for this inventory scan.",
        }
    if not has_hash:
        return {
            "BlocklistMatch": "UNKNOWN",
            "BlocklistAssessment": "MISSING_OR_INVALID_SHA256",
            "BlocklistEvidence": "The driver has no valid SHA256, so hash-based blocklist matching is unavailable.",
        }
    if any(_clean(row.get("MatchedRuleID")) or _clean(row.get("MatchFound")).casefold() == "true" for row in rows):
        rules = _unique([row.get("MatchedRuleID") for row in rows])
        names = _unique([row.get("MatchedFriendlyName") for row in rows])
        return {
            "BlocklistMatch": "YES",
            "BlocklistAssessment": "POTENTIAL_MICROSOFT_BLOCKLIST_HASH_MATCH",
            "BlocklistEvidence": (
                "The SHA256 matches a rule in the current device blocklist analysis. "
                "This is policy evidence, not proof of exploitability or current vulnerability."
            ),
            "MatchedRuleID": " ; ".join(rules),
            "MatchedFriendlyName": " ; ".join(names),
        }
    if rows and all(_clean(row.get("AnalysisStatus")).upper() in {"NO_MATCH_FOUND", "NO_SHA256_MATCH_FOUND"} for row in rows):
        return {
            "BlocklistMatch": "NO",
            "BlocklistAssessment": "NO_SHA256_DENY_MATCH_FOUND",
            "BlocklistEvidence": "No SHA256 deny-rule match was reported for this scan; this does not prove that the driver is safe.",
        }
    return {
        "BlocklistMatch": "UNKNOWN",
        "BlocklistAssessment": "BLOCKLIST_STATUS_REQUIRES_REVIEW",
        "BlocklistEvidence": "The current blocklist result is missing or has an unrecognized status.",
    }


class DeviceEvidenceRiskService:
    def __init__(
        self,
        inventory_service: DeviceDriverInventoryService = device_driver_inventory_service,
        blocklist_service: DeviceBlocklistAnalysisService = device_blocklist_analysis_service,
        cve_service: DeviceCveAnalysisService = device_cve_analysis_service,
        project_root: Path = PROJECT_ROOT,
    ) -> None:
        self.inventory_service = inventory_service
        self.blocklist_service = blocklist_service
        self.cve_service = cve_service
        self.project_root = Path(project_root).resolve()
        self._assessment_lock = threading.Lock()

    @staticmethod
    def _analysis_current(response: Dict[str, Any], scan_id: str) -> bool:
        latest = response.get("latest_analysis")
        return bool(
            response.get("is_fresh")
            and isinstance(latest, dict)
            and latest.get("status") == "success"
            and latest.get("inventory_scan_id") == scan_id
            and response.get("results_inventory_scan_id") == scan_id
        )

    @staticmethod
    def _analysis_root(service: Any, device_id: str) -> Path:
        return service._device_root(device_id)

    @staticmethod
    def _read_run_output(root: Path, manifest: Dict[str, Any], filename: str) -> List[Dict[str, str]]:
        run_id = _clean(manifest.get("run_id"))
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise EvidenceRiskError("An upstream analysis contains an invalid run ID.")
        run_root = (root / "runs" / run_id).resolve()
        path = (run_root / "output" / filename).resolve()
        if run_root not in path.parents:
            raise EvidenceRiskError("An upstream analysis result path is invalid.")
        if not path.is_file():
            return []
        return _read_csv(path)

    @staticmethod
    def _outcomes_by_index(coverage: Any, scan_id: str) -> Dict[int, Dict[str, Any]]:
        if not isinstance(coverage, dict) or coverage.get("inventory_scan_id") != scan_id:
            return {}
        outcomes = coverage.get("driver_outcomes")
        if not isinstance(outcomes, list):
            return {}
        result: Dict[int, Dict[str, Any]] = {}
        for item in outcomes:
            if not isinstance(item, dict) or item.get("inventory_scan_id") != scan_id:
                continue
            try:
                index = int(item.get("inventory_record_index"))
            except (TypeError, ValueError):
                continue
            if index > 0:
                result[index] = item
        return result

    @staticmethod
    def _summary(rows: List[Dict[str, Any]]) -> Dict[str, int]:
        categories = [_clean(row.get("EvidenceClassification")).upper() for row in rows]
        return {
            "total_drivers": len(rows),
            "drivers_with_evidence": sum(
                category in {"DRIVER_LEVEL_EVIDENCE", "PRODUCT_LEVEL_MATCH", "VENDOR_LEVEL_MATCH", "DIFFERENT_COMPONENT_MATCH"}
                or _clean(row.get("BlocklistMatch")).upper() == "YES"
                for category, row in zip(categories, rows)
            ),
            "driver_level_evidence": categories.count("DRIVER_LEVEL_EVIDENCE"),
            "product_level_matches": categories.count("PRODUCT_LEVEL_MATCH"),
            "vendor_level_matches": categories.count("VENDOR_LEVEL_MATCH"),
            "different_component_matches": categories.count("DIFFERENT_COMPONENT_MATCH"),
            "insufficient_evidence": categories.count("INSUFFICIENT_EVIDENCE"),
            "no_relevant_matches": categories.count("NO_RELEVANT_MATCH"),
            "missing_metadata": sum(bool(row.get("MissingMetadata")) for row in rows),
            "missing_or_invalid_sha256": sum(not bool(_sha256(row.get("SHA256"))) for row in rows),
            "blocklist_hash_matches": sum(_clean(row.get("BlocklistMatch")).upper() == "YES" for row in rows),
        }

    def _current_snapshot(self) -> Dict[str, Any]:
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        scan = inventory.get("latest_scan") if isinstance(inventory.get("latest_scan"), dict) else None
        if not device:
            return {
                "items": [],
                "summary": self._summary([]),
                "analysis_status": str(inventory.get("scan_status") or "unsupported"),
                "is_fresh": False,
                "device": None,
                "inventory_scan": None,
                "blocklist_analysis": None,
                "cve_analysis": None,
                "warnings": [str(inventory.get("error") or "Current-device Windows inventory is unavailable.")],
            }
        scan_id = _clean((scan or {}).get("run_id"))
        if not scan or not scan_id:
            return {
                "items": [],
                "summary": self._summary([]),
                "analysis_status": "no_inventory",
                "is_fresh": False,
                "device": device,
                "inventory_scan": None,
                "blocklist_analysis": None,
                "cve_analysis": None,
                "warnings": ["Run a successful Windows driver inventory scan before reviewing evidence."],
            }
        device_id = _clean(device.get("device_id"))
        if not DEVICE_ID_PATTERN.fullmatch(device_id):
            raise EvidenceRiskError("The local device identifier is invalid.")

        warnings: List[str] = []
        try:
            blocklist_response = self.blocklist_service.get_current(
                page=1,
                page_size=1,
                include_all_rows=True,
            )
        except (BlocklistRequestError, OSError, EvidenceRiskError) as error:
            blocklist_response = {
                "analysis_status": "unavailable",
                "is_fresh": False,
                "latest_analysis": None,
                "results_inventory_scan_id": None,
                "error": _clean(error).replace(str(self.project_root), "<project-root>"),
            }
        try:
            cve_response = self.cve_service.get_current(
                page=1,
                page_size=1,
                include_all_rows=True,
            )
        except (CveAnalysisRequestError, OSError, EvidenceRiskError) as error:
            cve_response = {
                "analysis_status": "unavailable",
                "is_fresh": False,
                "latest_analysis": None,
                "results_inventory_scan_id": None,
                "error": _clean(error).replace(str(self.project_root), "<project-root>"),
            }
        blocklist_fresh = self._analysis_current(blocklist_response, scan_id)
        cve_fresh = self._analysis_current(cve_response, scan_id)

        blocklist_manifest = blocklist_response.get("latest_analysis") if blocklist_fresh else None
        cve_manifest = cve_response.get("latest_analysis") if cve_fresh else None
        blocklist_rows: List[Dict[str, str]] = (
            blocklist_response.pop("all_rows", []) if blocklist_fresh else []
        )
        cve_rows: List[Dict[str, str]] = cve_response.pop("all_rows", []) if cve_fresh else []
        driver_level_rows: List[Dict[str, str]] = []
        candidate_rows: List[Dict[str, str]] = []
        evidence_rows: List[Dict[str, str]] = []
        if cve_manifest:
            cve_root = self._analysis_root(self.cve_service, device_id)
            driver_level_rows = self._read_run_output(cve_root, cve_manifest, "driver_level_results.csv")
            candidate_rows = self._read_run_output(cve_root, cve_manifest, "candidate_review.csv")
            evidence_rows = self._read_run_output(cve_root, cve_manifest, "cve_evidence_results.csv")

        coverage = cve_response.get("coverage")
        outcomes = self._outcomes_by_index(coverage, scan_id)
        items = []
        for index, raw_driver in enumerate(inventory.get("drivers") or [], start=1):
            driver = dict(raw_driver)
            driver_hash = _sha256(driver.get("SHA256"))
            if not driver_hash:
                driver["SHA256"] = ""
            matched_cve_analysis = _match_rows(
                cve_rows,
                driver,
                ("DriverSHA256", "SHA256"),
                ("DriverName", "Name"),
            )
            matched_driver_level = _match_rows(
                driver_level_rows,
                driver,
                ("DriverSHA256", "SHA256"),
                ("DriverName", "Name"),
            )
            matched_candidate = _match_rows(
                candidate_rows,
                driver,
                ("DriverSHA256", "SHA256"),
                ("DriverName", "Name"),
            )
            matched_evidence = _match_rows(
                evidence_rows,
                driver,
                ("DriverSHA256", "SHA256"),
                ("DriverName", "Name"),
            )
            matched_blocklist = _match_rows(
                blocklist_rows,
                driver,
                ("SHA256",),
                ("Name",),
            ) if blocklist_fresh else []
            related_evidence = matched_cve_analysis + [
                row for row in matched_driver_level + matched_candidate + matched_evidence
                if row not in matched_cve_analysis
            ]
            related_cves = [row for row in related_evidence if _cve_id(row.get("CVE_ID"))]
            related_analysis_records = [
                row for row in matched_cve_analysis if not _cve_id(row.get("CVE_ID"))
            ]
            outcome = outcomes.get(index)
            classification = _evidence_classification(related_evidence, outcome)
            blocklist = _blocklist_result(matched_blocklist, bool(driver_hash), blocklist_fresh)
            missing_fields = [
                field for field in ("ResolvedPath", "OriginalFilename", "FileVersion", "CompanyName", "ProductName")
                if not _clean(driver.get(field))
            ]
            metadata_missing = bool(
                _clean(driver.get("MetadataError"))
                or (outcome and _clean(outcome.get("metadata_status")).upper() == "INCOMPLETE")
                or len(missing_fields) == 5
            )
            evidence_flags = [classification]
            if metadata_missing:
                evidence_flags.append("MISSING_METADATA")
            if not driver_hash:
                evidence_flags.append("MISSING_OR_INVALID_SHA256")
            if blocklist["BlocklistMatch"] == "YES":
                evidence_flags.append("BLOCKLIST_HASH_MATCH")
            elif blocklist["BlocklistMatch"] == "NO":
                evidence_flags.append("BLOCKLIST_NO_MATCH")
            cve_ids = _unique([_cve_id(row.get("CVE_ID")) for row in related_cves])
            severities = _unique([_clean(row.get("Severity") or row.get("NVD_Severity")).upper() for row in related_cves])
            validation_statuses = _unique([
                row.get("ValidationStatus") or row.get("ApplicabilityStatus")
                for row in related_evidence
            ])
            evidence_notes = _unique([
                row.get("DriverLevelEvidenceNote")
                or row.get("ProductMatchEvidence")
                or row.get("DriverComponentEvidence")
                or row.get("EvidenceNote")
                for row in related_evidence
            ])
            direct = classification == "DRIVER_LEVEL_EVIDENCE"
            has_blocklist_match = blocklist["BlocklistMatch"] == "YES"
            review_required = (
                _clean(driver.get("HumanReviewRequired")).upper() == "YES"
                or any(_clean(row.get("HumanReviewRequired")).upper() == "YES" for row in related_evidence)
                or classification not in {"NO_RELEVANT_MATCH"}
                or has_blocklist_match
                or metadata_missing
                or not driver_hash
            )
            if direct:
                evidence_status = "DIRECT_DRIVER_EVIDENCE_REQUIRES_REVIEW"
                explanation = "Driver-level verification identified a same-component signal; it is not an automatic vulnerability confirmation."
            elif classification in {"PRODUCT_LEVEL_MATCH", "VENDOR_LEVEL_MATCH", "DIFFERENT_COMPONENT_MATCH"}:
                evidence_status = "INDIRECT_RESEARCH_LEAD_REQUIRES_REVIEW"
                explanation = "This is product, vendor, or different-component research evidence; it does not prove that this driver is vulnerable."
            elif has_blocklist_match:
                evidence_status = "BLOCKLIST_HASH_MATCH_REQUIRES_REVIEW"
                explanation = "The driver SHA256 matches a Microsoft blocklist rule; this is policy evidence, not a vulnerability verdict."
            elif classification == "NO_RELEVANT_MATCH":
                evidence_status = "NO_RELEVANT_MATCH_FOUND"
                explanation = "The current search completed without a relevant match; this does not prove that the driver is safe."
            else:
                evidence_status = "INCOMPLETE_EVIDENCE"
                explanation = "Available evidence is incomplete or could not establish a relevant match."
            if has_blocklist_match and classification not in {
                "DRIVER_LEVEL_EVIDENCE", "PRODUCT_LEVEL_MATCH", "VENDOR_LEVEL_MATCH", "DIFFERENT_COMPONENT_MATCH"
            }:
                evidence_status = "BLOCKLIST_HASH_MATCH_REQUIRES_REVIEW"
            provenance = {
                "inventory_scan_id": scan_id,
                "blocklist_run_id": (blocklist_manifest or {}).get("run_id"),
                "cve_run_id": (cve_manifest or {}).get("run_id"),
                "inventory_record_index": index,
                "inventory_record_id": f"{scan_id}:{index}",
                "cve_search_outcome": (outcome or {}).get("row_outcome"),
                "cve_search_source": (outcome or {}).get("search_source"),
            }
            row = {
                **driver,
                "DriverName": _clean(driver.get("Name")),
                "DriverPath": _clean(driver.get("ResolvedPath") or driver.get("PathName")),
                "SHA256": driver_hash,
                "CVEIDs": " ; ".join(cve_ids),
                "CVESeverity": " ; ".join(severities),
                "MatchClassification": classification,
                "EvidenceClassification": classification,
                "EvidenceClassifications": evidence_flags,
                "EvidenceStatus": evidence_status,
                "EvidenceExplanation": explanation,
                "ValidationStatus": " ; ".join(validation_statuses),
                "HumanReviewRequired": "YES" if review_required else "NO",
                "MissingMetadata": metadata_missing,
                "MissingMetadataFields": missing_fields,
                "EvidenceNotes": evidence_notes,
                "RelatedCVERecords": related_cves,
                "RelatedAnalysisRecords": related_analysis_records,
                "DriverLevelEvidenceRecords": matched_driver_level,
                "CandidateReviewRecords": matched_candidate,
                "CveEvidenceVerificationRecords": matched_evidence,
                "CveSearchOutcome": outcome,
                **blocklist,
                "BlocklistRecords": matched_blocklist,
                "BlocklistAnalysisStatus": blocklist_response.get("analysis_status"),
                **provenance,
            }
            items.append(row)

        if not blocklist_fresh:
            warnings.append(
                "Blocklist results are not available for the current inventory scan and were excluded from evidence correlation."
            )
            if blocklist_response.get("error"):
                warnings.append(_clean(blocklist_response.get("error")))
        if not cve_fresh:
            warnings.append(
                "CVE results are not available for the current inventory scan and were excluded from evidence correlation."
            )
            if cve_response.get("error"):
                warnings.append(_clean(cve_response.get("error")))
        if not outcomes and cve_fresh:
            warnings.append(
                "The CVE analysis does not contain reconciled per-inventory-row outcomes; detailed search coverage is unavailable."
            )
        return {
            "items": items,
            "summary": self._summary(items),
            "analysis_status": "success",
            "is_fresh": True,
            "device": device,
            "inventory_scan": scan,
            "blocklist_analysis": {
                "status": blocklist_response.get("analysis_status"),
                "is_fresh": blocklist_fresh,
                "run": _public_upstream_manifest(blocklist_manifest),
            },
            "cve_analysis": {
                "status": cve_response.get("analysis_status"),
                "is_fresh": cve_fresh,
                "run": _public_upstream_manifest(cve_manifest),
                "coverage": _public_coverage(coverage) if cve_fresh else None,
            },
            "warnings": warnings,
        }

    @staticmethod
    def _paginate(
        rows: List[Dict[str, Any]],
        q: str,
        classification: str,
        validation: str,
        blocklist: str,
        page: int,
        page_size: int,
        sort_by: str,
        sort_dir: str,
    ) -> Dict[str, Any]:
        selected = rows
        if classification:
            selected = [
                row for row in selected
                if _clean(row.get("EvidenceClassification")).casefold() == classification.casefold()
                or classification.casefold() in [
                    _clean(value).casefold() for value in (row.get("EvidenceClassifications") or [])
                ]
            ]
        if validation:
            selected = [row for row in selected if validation.casefold() in _clean(row.get("ValidationStatus")).casefold()]
        if blocklist:
            selected = [row for row in selected if _clean(row.get("BlocklistMatch")).casefold() == blocklist.casefold()]
        if q:
            needle = q.casefold()
            selected = [
                row for row in selected
                if any(needle in _clean(value).casefold() for key, value in row.items() if key not in {
                    "RelatedCVERecords", "DriverLevelEvidenceRecords", "CandidateReviewRecords",
                    "CveEvidenceVerificationRecords", "RelatedAnalysisRecords", "BlocklistRecords",
                    "CveSearchOutcome",
                })
            ]
        if selected and sort_by in selected[0]:
            selected = sorted(selected, key=lambda row: _clean(row.get(sort_by)).casefold(), reverse=sort_dir.casefold() == "desc")
        total = len(selected)
        total_pages = max(1, (total + page_size - 1) // page_size)
        start = (page - 1) * page_size
        return {
            "items": selected[start:start + page_size],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
        }

    def get_evidence(
        self,
        q: str = "",
        classification: str = "",
        validation: str = "",
        blocklist: str = "",
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "Name",
        sort_dir: str = "asc",
    ) -> Dict[str, Any]:
        snapshot = self._current_snapshot()
        page_data = self._paginate(
            snapshot["items"], q, classification, validation, blocklist,
            page, page_size, sort_by, sort_dir,
        )
        page_data["items"] = [
            {
                key: value for key, value in row.items()
                if key not in {
                    "RelatedCVERecords", "DriverLevelEvidenceRecords", "CandidateReviewRecords",
                    "CveEvidenceVerificationRecords", "RelatedAnalysisRecords", "BlocklistRecords",
                    "CveSearchOutcome",
                }
            }
            for row in page_data["items"]
        ]
        return {
            **page_data,
            "data_source": "Current device inventory with same-scan blocklist and NVD/CVE analysis only",
            "source_scope": "current_device",
            "analysis_status": snapshot["analysis_status"],
            "is_fresh": snapshot["is_fresh"],
            "device": snapshot["device"],
            "inventory_scan": snapshot["inventory_scan"],
            "blocklist_analysis": snapshot["blocklist_analysis"],
            "cve_analysis": snapshot["cve_analysis"],
            "summary": snapshot["summary"],
            "warnings": snapshot["warnings"],
            "notes": [
                "Driver-level evidence means the verification pipeline found a same-component signal; it is not an automatic vulnerability confirmation.",
                "Product-level, vendor-level, and different-component matches are indirect research leads, not proof that the actual driver is vulnerable.",
                "No blocklist match, no relevant CVE match, or missing evidence does not establish that a driver is safe.",
            ],
        }

    def get_driver_evidence(self, driver_id: str) -> Dict[str, Any]:
        snapshot = self._current_snapshot()
        needle_hash = _sha256(driver_id)
        if needle_hash:
            matches = [
                row for row in snapshot["items"]
                if _sha256(row.get("SHA256")) == needle_hash
            ]
        else:
            needle_name = _normalized_name(driver_id)
            matches = [
                row for row in snapshot["items"]
                if _normalized_name(row.get("Name")) == needle_name
            ]
        return {
            "found": bool(matches),
            "driver_id": driver_id,
            "items": matches,
            "total": len(matches),
            "analysis_status": snapshot["analysis_status"],
            "is_fresh": snapshot["is_fresh"],
            "device": snapshot["device"],
            "inventory_scan": snapshot["inventory_scan"],
            "blocklist_analysis": snapshot["blocklist_analysis"],
            "cve_analysis": snapshot["cve_analysis"],
            "warnings": snapshot["warnings"],
        }

    @staticmethod
    def _risk_root(project_root: Path, device_id: str) -> Path:
        if not DEVICE_ID_PATTERN.fullmatch(device_id):
            raise EvidenceRiskError("The local device identifier is invalid.")
        return project_root / "monitoring" / "device-inventory" / device_id / "risk-assessment"

    def _read_risk_manifest(
        self,
        root: Path,
        pointer_name: str,
        device_id: str,
    ) -> Optional[Dict[str, Any]]:
        pointer = _read_json(root / pointer_name)
        if not pointer:
            return None
        run_id = _clean(pointer.get("run_id"))
        if not RUN_ID_PATTERN.fullmatch(run_id):
            return None
        manifest = _read_json(root / "runs" / run_id / "manifest.json")
        if not manifest or manifest.get("run_id") != run_id or manifest.get("device_id") != device_id:
            return None
        if pointer_name == "latest_success.json" and manifest.get("status") != "success":
            return None
        return manifest

    @staticmethod
    def _read_risk_rows(root: Path, manifest: Dict[str, Any]) -> List[Dict[str, str]]:
        run_id = _clean(manifest.get("run_id"))
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise EvidenceRiskError("The risk run contains an invalid run ID.")
        run_root = (root / "runs" / run_id).resolve()
        path = (run_root / "results.csv").resolve()
        if run_root not in path.parents:
            raise EvidenceRiskError("The risk assessment result path is invalid.")
        return _read_csv(path)

    @staticmethod
    def _public_risk_manifest(manifest: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if manifest is None:
            return None
        public = dict(manifest)
        public.pop("device_id", None)
        return public

    def _risk_snapshot(self) -> Dict[str, Any]:
        evidence = self._current_snapshot()
        device = evidence.get("device")
        inventory_scan = evidence.get("inventory_scan")
        if not device or not inventory_scan:
            return {
                **evidence,
                "risk_analysis_status": "no_inventory",
                "risk_is_fresh": False,
                "latest_risk": None,
                "latest_risk_attempt": None,
                "risk_rows": [],
            }
        device_id = _clean(device.get("device_id"))
        root = self._risk_root(self.project_root, device_id)
        latest = self._read_risk_manifest(root, "latest_success.json", device_id)
        attempt = self._read_risk_manifest(root, "latest_attempt.json", device_id)
        scan_id = _clean(inventory_scan.get("run_id"))
        blocklist_info = evidence.get("blocklist_analysis") or {}
        cve_info = evidence.get("cve_analysis") or {}
        blocklist_manifest = blocklist_info.get("run") if isinstance(blocklist_info.get("run"), dict) else {}
        cve_manifest = cve_info.get("run") if isinstance(cve_info.get("run"), dict) else {}
        blocklist_run_id = _clean(blocklist_manifest.get("run_id"))
        cve_run_id = _clean(cve_manifest.get("run_id"))
        is_fresh = bool(
            latest
            and latest.get("inventory_scan_id") == scan_id
            and latest.get("blocklist_run_id") == (blocklist_run_id or None)
            and latest.get("cve_run_id") == (cve_run_id or None)
        )
        failed_attempt = bool(attempt and attempt.get("status") == "failed" and attempt.get("inventory_scan_id") == scan_id)
        rows = self._read_risk_rows(root, latest) if latest else []
        status = "failed" if failed_attempt else ("success" if is_fresh else ("stale" if latest else "not_assessed"))
        return {
            **evidence,
            "risk_analysis_status": status,
            "risk_is_fresh": is_fresh,
            "latest_risk": latest,
            "latest_risk_attempt": attempt,
            "risk_rows": rows,
        }

    @staticmethod
    def _risk_summary(rows: List[Dict[str, Any]]) -> Dict[str, int]:
        categories = [_clean(row.get("RiskCategory")).upper() for row in rows]
        return {
            "total_drivers_assessed": len(rows),
            "drivers_requiring_investigation": sum(
                category != "NO_DIRECT_RISK_SIGNAL_FOUND" for category in categories
            ),
            "confirmed_vulnerable_drivers": sum(_clean(row.get("ConfirmedVulnerable")).upper() == "YES" for row in rows),
            "drivers_requiring_human_review": sum(_clean(row.get("HumanReviewRequired")).upper() == "YES" for row in rows),
            "critical_priority": categories.count("CRITICAL_INVESTIGATION_PRIORITY"),
            "high_priority": categories.count("HIGH_INVESTIGATION_PRIORITY"),
            "medium_priority": categories.count("MEDIUM_INVESTIGATION_PRIORITY"),
            "low_priority": categories.count("LOWER_PRIORITY_MANUAL_REVIEW"),
            "incomplete_evidence": categories.count("INCOMPLETE_EVIDENCE"),
            "no_direct_risk_signal": categories.count("NO_DIRECT_RISK_SIGNAL_FOUND"),
        }

    @staticmethod
    def _risk_paginate(
        rows: List[Dict[str, Any]],
        q: str,
        category: str,
        company: str,
        signature: str,
        review: str,
        evidence_classification: str,
        page: int,
        page_size: int,
        sort_by: str,
        sort_dir: str,
    ) -> Dict[str, Any]:
        selected = rows
        if category:
            selected = [row for row in selected if _clean(row.get("RiskCategory")).casefold() == category.casefold()]
        if company:
            selected = [row for row in selected if company.casefold() in _clean(row.get("CompanyName")).casefold()]
        if signature:
            selected = [row for row in selected if signature.casefold() in _clean(row.get("SignatureAssessment")).casefold()]
        if review:
            selected = [row for row in selected if _clean(row.get("HumanReviewRequired")).casefold() == review.casefold()]
        if evidence_classification:
            selected = [row for row in selected if _clean(row.get("EvidenceClassification")).casefold() == evidence_classification.casefold()]
        if q:
            needle = q.casefold()
            selected = [
                row for row in selected
                if any(needle in _clean(value).casefold() for value in row.values())
            ]
        if selected and sort_by in selected[0]:
            selected = sorted(
                selected,
                key=lambda row: float(row.get(sort_by) or 0) if sort_by == "RiskPriorityScore" else _clean(row.get(sort_by)).casefold(),
                reverse=sort_dir.casefold() == "desc",
            )
        total = len(selected)
        total_pages = max(1, (total + page_size - 1) // page_size)
        start = (page - 1) * page_size
        return {
            "items": selected[start:start + page_size],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
        }

    def get_risk(
        self,
        q: str = "",
        category: str = "",
        company: str = "",
        signature: str = "",
        review: str = "",
        evidence_classification: str = "",
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "RiskPriorityScore",
        sort_dir: str = "desc",
    ) -> Dict[str, Any]:
        snapshot = self._risk_snapshot()
        page_data = self._risk_paginate(
            snapshot["risk_rows"], q, category, company, signature, review,
            evidence_classification, page, page_size, sort_by, sort_dir,
        )
        return {
            **page_data,
            "analysis_status": snapshot["risk_analysis_status"],
            "is_fresh": snapshot["risk_is_fresh"],
            "data_source": "Current device inventory and same-scan device-specific analyses",
            "source_scope": "current_device",
            "device": snapshot.get("device"),
            "inventory_scan": snapshot.get("inventory_scan"),
            "latest_analysis": self._public_risk_manifest(snapshot.get("latest_risk")),
            "latest_attempt": self._public_risk_manifest(snapshot.get("latest_risk_attempt")),
            "summary": self._risk_summary(snapshot["risk_rows"]) if snapshot["latest_risk"] else None,
            "upstream": {
                "blocklist": snapshot.get("blocklist_analysis"),
                "cve": snapshot.get("cve_analysis"),
            },
            "warnings": snapshot.get("warnings", []),
            "interpretation_note": (
                "Risk categories and scores are produced by the existing risk engine and represent investigation priority, "
                "not vulnerability probability. ConfirmedVulnerable and HumanReviewRequired remain independent."
            ),
        }

    def get_risk_summary(self) -> Dict[str, Any]:
        response = self.get_risk(page=1, page_size=1)
        return {
            key: value for key, value in response.items()
            if key not in {"items", "total", "page", "page_size", "total_pages"}
        }

    def get_risk_driver(self, driver_id: str) -> Dict[str, Any]:
        snapshot = self._risk_snapshot()
        digest = _sha256(driver_id)
        if digest:
            rows = [row for row in snapshot["risk_rows"] if _sha256(row.get("SHA256") or row.get("DriverSHA256")) == digest]
        else:
            name = _normalized_name(driver_id)
            rows = [row for row in snapshot["risk_rows"] if _normalized_name(row.get("Name") or row.get("DriverName")) == name]
        detailed_rows = []
        for risk_row in rows:
            evidence_rows = _match_rows(
                snapshot["items"],
                risk_row,
                ("SHA256", "DriverSHA256"),
                ("Name", "DriverName"),
            )
            detailed_rows.append({
                **risk_row,
                "EvidenceRecords": [
                    record for evidence_row in evidence_rows
                    for record in evidence_row.get("RelatedCVERecords", [])
                ],
                "BlocklistRecords": [
                    record for evidence_row in evidence_rows
                    for record in evidence_row.get("BlocklistRecords", [])
                ],
                "MissingMetadataFields": [
                    field for evidence_row in evidence_rows
                    for field in evidence_row.get("MissingMetadataFields", [])
                ],
            })
        return {
            "found": bool(detailed_rows),
            "driver_id": driver_id,
            "items": detailed_rows,
            "total": len(detailed_rows),
            "analysis_status": snapshot["risk_analysis_status"],
            "is_fresh": snapshot["risk_is_fresh"],
            "latest_analysis": self._public_risk_manifest(snapshot["latest_risk"]),
            "warnings": snapshot.get("warnings", []),
        }

    def assess(self) -> Dict[str, Any]:
        if not self._assessment_lock.acquire(blocking=False):
            raise RiskAssessmentBusy("A risk assessment is already running for this device.")
        try:
            evidence = self._current_snapshot()
            device = evidence.get("device")
            inventory_scan = evidence.get("inventory_scan")
            if not device or not inventory_scan or not evidence.get("items") and evidence.get("analysis_status") != "success":
                raise RiskAssessmentUnavailable("A successful current-device inventory scan is required before risk assessment.")

            device_id = _clean(device.get("device_id"))
            scan_id = _clean(inventory_scan.get("run_id"))
            root = self._risk_root(self.project_root, device_id)
            root.mkdir(parents=True, exist_ok=True)
            run_id = uuid.uuid4().hex
            started_at = _utc_now()
            blocklist = evidence.get("blocklist_analysis") or {}
            cve = evidence.get("cve_analysis") or {}
            blocklist_run = blocklist.get("run") if blocklist.get("is_fresh") else None
            cve_run = cve.get("run") if cve.get("is_fresh") else None
            manifest: Dict[str, Any] = {
                "run_id": run_id,
                "status": "running",
                "started_at": started_at,
                "completed_at": None,
                "device_id": device_id,
                "inventory_scan_id": scan_id,
                "blocklist_run_id": (blocklist_run or {}).get("run_id"),
                "cve_run_id": (cve_run or {}).get("run_id"),
                "blocklist_analysis_status": blocklist.get("status"),
                "cve_analysis_status": cve.get("status"),
                "data_source": "Current device inventory + same-scan Microsoft blocklist and NVD/CVE validation outputs",
            }
            run_root = root / "runs" / run_id
            _write_json_atomic(run_root / "manifest.json", manifest)
            _write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})

            try:
                inventory_fields = (
                    "Name", "DisplayName", "State", "StartMode", "Started", "Status",
                    "ServiceType", "PathName", "ResolvedPath", "PathExists", "SHA256",
                    "FileVersion", "ProductVersion", "CompanyName", "ProductName",
                    "OriginalFilename", "SignatureStatus", "SignerSubject", "Thumbprint",
                    "MetadataError",
                )
                inventory_rows = [
                    {field: row.get(field, "") for field in inventory_fields}
                    for row in evidence["items"]
                ]
                blocklist_rows: List[Dict[str, Any]] = []
                cve_rows: List[Dict[str, Any]] = []
                for item in evidence["items"]:
                    blocklist_rows.extend(item.get("BlocklistRecords") or [])
                    cve_rows.extend(item.get("DriverLevelEvidenceRecords") or [])
                    outcome = item.get("CveSearchOutcome")
                    if (
                        not cve.get("is_fresh")
                        or not outcome
                        or _clean(outcome.get("row_outcome")).upper() != "SEARCHED"
                    ):
                        cve_rows.append({
                            "DriverName": item.get("Name", ""),
                            "DriverSHA256": item.get("SHA256", ""),
                            "CVE_ID": "",
                            "DriverLevelAssessment": "NVD_EVIDENCE_UNAVAILABLE",
                        })

                if _risk_engine is None:
                    raise RiskAssessmentUnavailable(
                        "Risk engine is unavailable in this deployment. "
                        f"Details: {_risk_engine_load_error or 'bundled risk_engine.py could not be loaded.'}"
                    )
                blocklist_rows = [dict(row) for row in blocklist_rows]
                for row in blocklist_rows:
                    status = _clean(row.get("AnalysisStatus")).upper()
                    if status == "NO_MATCH_FOUND":
                        row["AnalysisStatus"] = _risk_engine.BLOCKLIST_NO_MATCH
                    if not _sha256(row.get("SHA256")):
                        row["SHA256"] = ""
                cve_rows = [dict(row) for row in cve_rows]
                for row in cve_rows:
                    row_hash = _sha256(row.get("DriverSHA256") or row.get("SHA256"))
                    if row_hash:
                        row["DriverSHA256"] = row_hash
                    else:
                        row["DriverSHA256"] = ""
                for row in inventory_rows:
                    digest = _sha256(row.get("SHA256"))
                    row["SHA256"] = digest

                results = _risk_engine.assess_driver_rows(
                    inventory_rows,
                    blocklist_rows,
                    cve_rows,
                    blocklist_available=bool(blocklist.get("is_fresh")),
                )
                for index, (risk_row, evidence_row) in enumerate(zip(results, evidence["items"]), start=1):
                    risk_row.update({
                        "EvidenceClassification": evidence_row.get("EvidenceClassification"),
                        "EvidenceStatus": evidence_row.get("EvidenceStatus"),
                        "EvidenceExplanation": evidence_row.get("EvidenceExplanation"),
                        "RelatedCVEIDs": evidence_row.get("CVEIDs"),
                        "BlocklistMatch": evidence_row.get("BlocklistMatch"),
                        "EvidenceCompleteness": (
                            "INCOMPLETE"
                            if evidence_row.get("EvidenceClassification") == "INSUFFICIENT_EVIDENCE"
                            or not evidence_row.get("CveSearchOutcome")
                            or not (blocklist.get("is_fresh") and cve.get("is_fresh"))
                            else "AVAILABLE"
                        ),
                        "InventoryRecordIndex": index,
                        "InventoryRecordID": f"{scan_id}:{index}",
                        "InventoryScanID": scan_id,
                        "RiskRunID": run_id,
                        "BlocklistRunID": (blocklist_run or {}).get("run_id") or "",
                        "CVERunID": (cve_run or {}).get("run_id") or "",
                        "MissingMetadata": evidence_row.get("MissingMetadata"),
                        "MissingMetadataFields": " ; ".join(evidence_row.get("MissingMetadataFields") or []),
                    })
                    if _clean(risk_row.get("ConfirmedVulnerable")).upper() != "YES":
                        risk_row["ConfirmedVulnerable"] = "NO"

                if len(results) != len(evidence["items"]):
                    raise EvidenceRiskError("The risk engine did not return one result per inventory row.")
                fields = list(dict.fromkeys(key for row in results for key in row))
                output_path = run_root / "results.csv"
                output_path.parent.mkdir(parents=True, exist_ok=True)
                temporary_path = output_path.with_name(output_path.name + ".tmp")
                with temporary_path.open("w", encoding="utf-8-sig", newline="") as stream:
                    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(results)
                temporary_path.replace(output_path)
                completed_at = _utc_now()
                manifest.update({
                    "status": "success",
                    "completed_at": completed_at,
                    "result_file": "results.csv",
                    "result_count": len(results),
                    "summary": self._risk_summary(results),
                    "warnings": evidence.get("warnings", []),
                })
                _write_json_atomic(run_root / "manifest.json", manifest)
                _write_json_atomic(root / "latest_success.json", {"run_id": run_id})
                _write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})
                return self.get_risk(page=1, page_size=25)
            except (OSError, csv.Error, ValueError, TypeError, KeyError, EvidenceRiskError) as error:
                failure = _clean(error) or "Risk assessment failed."
                manifest.update({
                    "status": "failed",
                    "completed_at": _utc_now(),
                    "error": failure,
                })
                _write_json_atomic(run_root / "manifest.json", manifest)
                _write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})
                logger.error("Device risk assessment %s failed: %s", run_id, failure)
                raise RiskAssessmentUnavailable(failure) from error
        finally:
            self._assessment_lock.release()

    def list_runs(self, limit: int = 50) -> Dict[str, Any]:
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        if not device:
            return {"device": None, "items": [], "total": 0}
        device_id = _clean(device.get("device_id"))
        root = self._risk_root(self.project_root, device_id)
        runs_dir = root / "runs"
        manifests = []
        if runs_dir.is_dir():
            for manifest_path in runs_dir.glob("*/manifest.json"):
                manifest = _read_json(manifest_path)
                if manifest and manifest.get("device_id") == device_id:
                    manifests.append(manifest)
        manifests.sort(key=lambda row: _clean(row.get("completed_at") or row.get("started_at")), reverse=True)
        return {"device": device, "items": manifests[:limit], "total": len(manifests)}

    def get_run(
        self,
        run_id: str,
        q: str = "",
        category: str = "",
        company: str = "",
        signature: str = "",
        review: str = "",
        evidence_classification: str = "",
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "RiskPriorityScore",
        sort_dir: str = "desc",
    ) -> Dict[str, Any]:
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise RiskRunNotFound("Risk assessment run was not found.")
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        if not device:
            raise RiskRunNotFound("Risk assessment run was not found for this device.")
        device_id = _clean(device.get("device_id"))
        root = self._risk_root(self.project_root, device_id)
        manifest = _read_json(root / "runs" / run_id / "manifest.json")
        if not manifest or manifest.get("device_id") != device_id:
            raise RiskRunNotFound("Risk assessment run was not found for this device.")
        rows = self._read_risk_rows(root, manifest)
        data = self._risk_paginate(
            rows, q, category, company, signature, review, evidence_classification,
            page, page_size, sort_by, sort_dir,
        )
        current_scan_id = _clean((inventory.get("latest_scan") or {}).get("run_id"))
        return {
            **data,
            "run": self._public_risk_manifest(manifest),
            "is_current_inventory": bool(manifest.get("inventory_scan_id") == current_scan_id),
        }

    def export_evidence(self) -> Tuple[str, str]:
        snapshot = self._current_snapshot()
        if not snapshot.get("inventory_scan"):
            raise RiskAssessmentUnavailable("There is no successful current-device inventory to export.")
        rows = snapshot["items"]
        fields = list(dict.fromkeys(key for row in rows for key in row if key not in {
            "RelatedCVERecords", "DriverLevelEvidenceRecords", "CandidateReviewRecords",
            "CveEvidenceVerificationRecords", "RelatedAnalysisRecords", "BlocklistRecords",
            "CveSearchOutcome",
        }))
        output = StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        scan_id = _clean(snapshot["inventory_scan"].get("run_id"))
        hostname = re.sub(r"[^A-Za-z0-9_-]+", "-", _clean(snapshot["device"].get("hostname"))).strip("-") or "device"
        return output.getvalue(), f"driver-evidence-{hostname}-{scan_id}.csv"

    def export_risk(self) -> Tuple[str, str]:
        snapshot = self._risk_snapshot()
        latest = snapshot.get("latest_risk")
        if not latest or not snapshot.get("risk_is_fresh"):
            raise RiskAssessmentUnavailable("There is no successful risk assessment for the current inventory and analysis runs to export.")
        device_id = _clean((snapshot.get("device") or {}).get("device_id"))
        root = self._risk_root(self.project_root, device_id)
        rows = self._read_risk_rows(root, latest)
        fields = list(dict.fromkeys(key for row in rows for key in row))
        output = StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        hostname = re.sub(r"[^A-Za-z0-9_-]+", "-", _clean(snapshot["device"].get("hostname"))).strip("-") or "device"
        return output.getvalue(), f"risk-assessment-{hostname}-{latest['run_id']}.csv"


device_evidence_risk_service = DeviceEvidenceRiskService()
