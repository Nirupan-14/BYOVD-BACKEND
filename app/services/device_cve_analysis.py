from __future__ import annotations

import csv
import json
import logging
import os
import re
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import PROJECT_ROOT, RESEARCH_ENGINE_ROOT
from app.services.local_analysis import local_analysis_available
from app.services.device_driver_inventory import device_driver_inventory_service


logger = logging.getLogger(__name__)
DEVICE_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
ROW_OUTCOME_VALUES = (
    "SEARCHED",
    "PARTIAL",
    "NOT_SEARCHED_TERM_LIMIT",
    "NOT_SEARCHED_NETWORK_LIMIT",
    "FAILED",
    "MISSING_METADATA",
    "NO_SEARCH_TERM",
    "ANALYSIS_FAILED",
)
TERM_OUTCOME_VALUES = (
    "SEARCHED",
    "FAILED",
    "NOT_SEARCHED_TERM_LIMIT",
    "NOT_SEARCHED_NETWORK_LIMIT",
)
DRIVER_OUTCOME_FIELDS = [
    "inventory_record_id",
    "inventory_record_index",
    "inventory_scan_id",
    "driver_name",
    "driver_path",
    "driver_sha256",
    "metadata_status",
    "metadata_error",
    "hash_status",
    "row_outcome",
    "search_terms",
    "searched_search_terms",
    "unsearched_search_terms",
    "unsearched_search_reason",
    "search_outcome",
    "search_coverage",
    "search_source",
    "failed_search_terms",
    "term_outcomes",
]

INPUT_FIELDS = [
    "Name",
    "DisplayName",
    "State",
    "StartMode",
    "PathName",
    "ResolvedPath",
    "PathExists",
    "SHA256",
    "FileVersion",
    "ProductVersion",
    "CompanyName",
    "ProductName",
    "OriginalFilename",
    "SignatureStatus",
    "SignerSubject",
]

RESULT_FIELDS = [
    "DriverName",
    "DisplayName",
    "DriverPath",
    "CompanyName",
    "ProductName",
    "OriginalFilename",
    "FileVersion",
    "ProductVersion",
    "DriverSHA256",
    "SignatureStatus",
    "SignerSubject",
    "CVE_ID",
    "Description",
    "Published",
    "LastModified",
    "CVSSVersion",
    "CVSSScore",
    "CVSSVector",
    "Severity",
    "CWE",
    "References",
    "NVD_URL",
    "CPECriteria",
    "AffectedVersionDetails",
    "AffectedVendor",
    "AffectedProduct",
    "AffectedVersion",
    "NVDFetchStatus",
    "NVD_CWE",
    "NVD_References",
    "NVD_CPE_Criteria",
    "NVD_Vulnerable_CPE_Criteria",
    "NVD_Configuration_Operators",
    "NVD_CVSSVersion",
    "NVD_CVSSScore",
    "NVD_Severity",
    "NVD_CVSSVector",
    "DriverComponentAssessment",
    "DriverComponentEvidence",
    "CVEReferencedDriverFiles",
    "DriverCPEProducts",
    "VulnerableCPEProducts",
    "CPELogicalOperators",
    "CPEVersionBoundaries",
    "ProductCPEReview",
    "ProductMatchEvidence",
    "ProductVersionAssessment",
    "ProductVersionEvidence",
    "MatchClassification",
    "ValidationStatus",
    "ApplicabilityStatus",
    "DriverLevelAssessment",
    "DriverLevelEvidenceNote",
    "EvidenceAssessment",
    "EvidenceNote",
    "ConfirmedVulnerable",
    "HumanReviewRequired",
    "AnalysisStatus",
    "SearchStatus",
    "SearchCoverage",
    "SearchOutcome",
    "RowOutcome",
    "SearchSource",
    "DriverSearchSources",
    "FailedSearchTerms",
    "SearchTerms",
    "SearchedSearchTerms",
    "UnsearchedSearchTerms",
    "UnsearchedSearchReason",
    "MetadataStatus",
    "HashStatus",
    "SearchTerm",
    "Error",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clean(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text.casefold() in {"nan", "none", "null"} else text


def _sha256(value: Any) -> str:
    candidate = _clean(value).lower()
    if candidate.startswith("0x"):
        candidate = candidate[2:]
    return candidate if SHA256_PATTERN.fullmatch(candidate) else ""


def _driver_name(row: Dict[str, Any]) -> str:
    return _clean(row.get("DriverName") or row.get("Name"))


def _driver_identity(row: Dict[str, Any]) -> str:
    digest = _sha256(row.get("DriverSHA256") or row.get("SHA256"))
    if digest:
        return "sha256:" + digest
    return "name:" + _driver_name(row).casefold()


def _record_key(row: Dict[str, Any]) -> Tuple[str, str, str]:
    return (
        _driver_identity(row),
        _driver_name(row).casefold(),
        _clean(row.get("CVE_ID")).upper(),
    )


def _tokens(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", _clean(value).casefold())


class CveAnalysisRequestError(RuntimeError):
    pass


class CveAnalysisUnavailable(CveAnalysisRequestError):
    pass


class CveAnalysisNoInventory(CveAnalysisRequestError):
    pass


class CveAnalysisInProgress(CveAnalysisRequestError):
    pass


class CveAnalysisFailed(CveAnalysisRequestError):
    pass


class CveRunNotFound(CveAnalysisRequestError):
    pass


class DeviceCveAnalysisService:
    """Runs the existing NVD/CVE pipeline against one device's inventory snapshot."""

    def __init__(
        self,
        inventory_service: Any = None,
        project_root: Path = PROJECT_ROOT,
        analysis_timeout: int = 7200,
    ) -> None:
        self.inventory_service = inventory_service or device_driver_inventory_service
        self.project_root = Path(project_root).resolve()
        engine_root = RESEARCH_ENGINE_ROOT
        self.analysis_timeout = analysis_timeout
        self._analysis_lock = threading.Lock()
        # Keep caches backend-local and writable (also avoids writing into bundled package on Render).
        self.nvd_cache_dir = self.project_root / "monitoring" / "cache" / "nvd-analysis"
        self.evidence_cache_dir = (
            self.project_root
            / "monitoring"
            / "cache"
            / "cve-validation"
            / "nvd_cve_records"
        )
        self.scripts = {
            "nvd": engine_root / "vulnerability-analysis" / "nvd-analysis" / "nvd_analyzer.py",
            "validator": engine_root / "vulnerability-analysis" / "cve-validation" / "cve_validator.py",
            "applicability": engine_root / "vulnerability-analysis" / "cve-validation" / "applicability_analyzer.py",
            "candidate_review": engine_root / "vulnerability-analysis" / "cve-validation" / "candidate_review.py",
            "evidence": engine_root / "vulnerability-analysis" / "cve-validation" / "cve_evidence_verifier.py",
            "driver_level": engine_root / "vulnerability-analysis" / "cve-validation" / "driver_level_verifier.py",
        }

    def _device_root(self, device_id: str) -> Path:
        if not DEVICE_ID_PATTERN.fullmatch(device_id):
            raise CveAnalysisUnavailable("The current Windows device identifier is invalid.")
        return self.project_root / "monitoring" / "device-inventory" / device_id / "cve-analysis"

    @staticmethod
    def _write_json_atomic(path: Path, payload: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        temporary.replace(path)

    @staticmethod
    def _read_json(path: Path) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise CveAnalysisUnavailable(f"Could not read CVE analysis metadata: {error}") from error
        if not isinstance(data, dict):
            raise CveAnalysisUnavailable("CVE analysis metadata has an invalid format.")
        return data

    def _read_manifest(
        self, root: Path, pointer_name: str, device_id: str
    ) -> Optional[Dict[str, Any]]:
        pointer = self._read_json(root / pointer_name)
        if pointer is None:
            return None
        run_id = str(pointer.get("run_id") or "")
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise CveAnalysisUnavailable("The CVE analysis pointer contains an invalid run ID.")
        manifest = self._read_json(root / "runs" / run_id / "manifest.json")
        if manifest is None or manifest.get("run_id") != run_id:
            raise CveAnalysisUnavailable("The CVE analysis pointer references a missing run.")
        device = manifest.get("device")
        if not isinstance(device, dict) or device.get("device_id") != device_id:
            raise CveAnalysisUnavailable("The CVE analysis run does not belong to this device.")
        if pointer_name == "latest_success.json" and manifest.get("status") != "success":
            raise CveAnalysisUnavailable("The latest successful CVE analysis is incomplete.")
        return manifest

    @staticmethod
    def _read_csv(path: Path) -> List[Dict[str, str]]:
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as stream:
                reader = csv.DictReader(stream)
                if reader.fieldnames is None:
                    raise CveAnalysisFailed(f"The analysis output has no CSV header: {path.name}")
                return [
                    {str(key): _clean(value) for key, value in row.items() if key is not None}
                    for row in reader
                ]
        except OSError as error:
            raise CveAnalysisFailed(f"Could not read CVE analysis output {path.name}: {error}") from error
        except csv.Error as error:
            raise CveAnalysisFailed(f"CVE analysis output {path.name} is invalid: {error}") from error

    @staticmethod
    def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)

    @staticmethod
    def _summarize_coverage(
        driver_outcomes: List[Dict[str, Any]],
        inventory_scan_id: Optional[str],
        status_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        row_outcome_counts = {outcome: 0 for outcome in ROW_OUTCOME_VALUES}
        term_outcome_counts = {
            "SEARCHED_CACHE": 0,
            "SEARCHED_NVD": 0,
            "FAILED": 0,
            "NOT_SEARCHED_TERM_LIMIT": 0,
            "NOT_SEARCHED_NETWORK_LIMIT": 0,
        }
        indexes = set()
        metadata_incomplete = 0
        missing_hash = 0
        matched_rows = 0
        term_limit_rows = 0
        network_limit_rows = 0
        failed_terms = 0

        for outcome in driver_outcomes:
            index = outcome.get("inventory_record_index")
            if not isinstance(index, int) or index < 1 or index in indexes:
                raise CveAnalysisFailed("Per-driver coverage has a missing or duplicate inventory row index.")
            indexes.add(index)
            if inventory_scan_id and outcome.get("inventory_scan_id") != inventory_scan_id:
                raise CveAnalysisFailed("Per-driver coverage is linked to a different inventory scan.")
            expected_id = f"{inventory_scan_id or 'unknown'}:{index}"
            if outcome.get("inventory_record_id") != expected_id:
                raise CveAnalysisFailed("Per-driver coverage has an invalid stable inventory row ID.")

            row_outcome = _clean(outcome.get("row_outcome")).upper()
            if row_outcome not in row_outcome_counts:
                raise CveAnalysisFailed(f"Per-driver coverage has an invalid row outcome: {row_outcome or 'missing'}.")
            row_outcome_counts[row_outcome] += 1

            metadata_status = _clean(outcome.get("metadata_status")).upper()
            if metadata_status not in {"AVAILABLE", "INCOMPLETE"}:
                raise CveAnalysisFailed("Per-driver coverage is missing its metadata status.")
            metadata_incomplete += metadata_status == "INCOMPLETE"
            hash_status = _clean(outcome.get("hash_status")).upper()
            if hash_status not in {"AVAILABLE", "MISSING_OR_INVALID"}:
                raise CveAnalysisFailed("Per-driver coverage is missing its hash status.")
            missing_hash += hash_status == "MISSING_OR_INVALID"
            terms = outcome.get("term_outcomes")
            if not isinstance(terms, list):
                raise CveAnalysisFailed("Per-driver coverage has invalid term-level outcomes.")

            has_match = False
            row_has_term_limit = False
            row_has_network_limit = False
            row_failed_terms = 0
            row_searched_terms = 0
            for term in terms:
                if not isinstance(term, dict):
                    raise CveAnalysisFailed("Per-driver coverage contains an invalid term outcome.")
                term_status = _clean(term.get("outcome")).upper()
                if term_status not in TERM_OUTCOME_VALUES:
                    raise CveAnalysisFailed(f"Per-driver coverage has an invalid term outcome: {term_status or 'missing'}.")
                if not _clean(term.get("search_term")):
                    raise CveAnalysisFailed("Per-driver coverage contains a term outcome without a search term.")
                if term_status == "SEARCHED":
                    source = _clean(term.get("source")).upper()
                    if source not in {"CACHE", "NVD"}:
                        raise CveAnalysisFailed("A searched NVD term is missing its cache/network source.")
                    match_count = term.get("match_count")
                    if type(match_count) is not int or match_count < 0:
                        raise CveAnalysisFailed("A searched term has an invalid match count.")
                    term_outcome_counts["SEARCHED_" + source] += 1
                    row_searched_terms += 1
                    has_match = has_match or match_count > 0
                else:
                    if term.get("match_count") is not None or _clean(term.get("source")):
                        raise CveAnalysisFailed("An unsearched term has unexpected result metadata.")
                    term_outcome_counts[term_status] += 1
                    if term_status == "FAILED":
                        row_failed_terms += 1
                    elif term_status == "NOT_SEARCHED_TERM_LIMIT":
                        row_has_term_limit = True
                    elif term_status == "NOT_SEARCHED_NETWORK_LIMIT":
                        row_has_network_limit = True

            if row_outcome == "ANALYSIS_FAILED":
                expected_row_outcome = "ANALYSIS_FAILED"
            elif row_failed_terms:
                expected_row_outcome = "FAILED"
            elif not terms:
                expected_row_outcome = (
                    "MISSING_METADATA" if metadata_status == "INCOMPLETE" else "NO_SEARCH_TERM"
                )
            elif row_searched_terms == len(terms):
                expected_row_outcome = "SEARCHED"
            elif row_searched_terms:
                expected_row_outcome = "PARTIAL"
            elif row_has_network_limit:
                expected_row_outcome = "NOT_SEARCHED_NETWORK_LIMIT"
            else:
                expected_row_outcome = "NOT_SEARCHED_TERM_LIMIT"
            if row_outcome != expected_row_outcome:
                raise CveAnalysisFailed(
                    "A row-level coverage outcome disagrees with its term-level outcomes."
                )

            matched_rows += has_match
            term_limit_rows += row_has_term_limit
            network_limit_rows += row_has_network_limit
            failed_terms += row_failed_terms

        if indexes != set(range(1, len(driver_outcomes) + 1)):
            raise CveAnalysisFailed("Per-driver coverage does not contain every inventory row exactly once.")
        if sum(row_outcome_counts.values()) != len(driver_outcomes):
            raise CveAnalysisFailed("Per-driver coverage outcomes do not reconcile to the inventory row count.")

        total = len(driver_outcomes)
        if status_override:
            coverage_status = status_override
        elif row_outcome_counts["ANALYSIS_FAILED"]:
            coverage_status = "failed"
        elif any(row_outcome_counts[key] for key in (
            "PARTIAL", "NOT_SEARCHED_TERM_LIMIT", "NOT_SEARCHED_NETWORK_LIMIT", "FAILED",
        )):
            coverage_status = "partial"
        elif row_outcome_counts["MISSING_METADATA"] or row_outcome_counts["NO_SEARCH_TERM"]:
            coverage_status = "insufficient"
        else:
            coverage_status = "complete"

        return {
            "accounting_version": 2,
            "status": coverage_status,
            "inventory_scan_id": inventory_scan_id,
            "total_inventory_records": total,
            "row_outcome_counts": row_outcome_counts,
            "searched_driver_records": row_outcome_counts["SEARCHED"],
            "partially_searched_driver_records": row_outcome_counts["PARTIAL"],
            "not_searched_driver_records": (
                row_outcome_counts["NOT_SEARCHED_TERM_LIMIT"]
                + row_outcome_counts["NOT_SEARCHED_NETWORK_LIMIT"]
            ),
            "failed_search_driver_records": row_outcome_counts["FAILED"],
            "missing_metadata_driver_records": row_outcome_counts["MISSING_METADATA"],
            "no_search_term_driver_records": row_outcome_counts["NO_SEARCH_TERM"],
            "analysis_failed_driver_records": row_outcome_counts["ANALYSIS_FAILED"],
            "incomplete_metadata_driver_records": metadata_incomplete,
            "missing_hash_driver_records": missing_hash,
            "matched_driver_records": matched_rows,
            "searched_no_match_driver_records": sum(
                outcome["row_outcome"] == "SEARCHED"
                and not any(
                    int(term.get("match_count") or 0) > 0
                    for term in outcome["term_outcomes"]
                    if term["outcome"] == "SEARCHED"
                )
                for outcome in driver_outcomes
            ),
            "term_limit_driver_records": term_limit_rows,
            "network_request_limit_driver_records": network_limit_rows,
            "failed_search_term_count": failed_terms,
            "driver_term_outcome_counts": term_outcome_counts,
            "search_limit_reached": term_limit_rows > 0,
            "network_request_limit_reached": network_limit_rows > 0,
            "outcomes_file": "output/driver_search_outcomes.csv",
            "driver_outcomes": driver_outcomes,
        }

    @staticmethod
    def _driver_outcomes_from_nvd_rows(
        drivers: List[Dict[str, Any]],
        nvd_rows: List[Dict[str, str]],
        inventory_scan_id: str,
    ) -> List[Dict[str, Any]]:
        outcomes_by_index: Dict[int, Dict[str, Any]] = {}
        for row in nvd_rows:
            try:
                record_index = int(_clean(row.get("InventoryRecordIndex")))
            except ValueError as error:
                raise CveAnalysisFailed(
                    "NVD analysis output is missing an inventory record index."
                ) from error
            if record_index < 1 or record_index > len(drivers):
                raise CveAnalysisFailed(
                    "NVD analysis output contains an invalid inventory record index."
                )
            try:
                term_outcomes = json.loads(row.get("SearchTermOutcomes") or "[]")
            except json.JSONDecodeError as error:
                raise CveAnalysisFailed(
                    "NVD analysis output contains malformed term-level outcomes."
                ) from error
            if not isinstance(term_outcomes, list):
                raise CveAnalysisFailed("NVD analysis output contains invalid term-level outcomes.")

            driver = drivers[record_index - 1]
            outcome = {
                "inventory_record_id": f"{inventory_scan_id}:{record_index}",
                "inventory_record_index": record_index,
                "inventory_scan_id": inventory_scan_id,
                "driver_name": _clean(driver.get("Name")),
                "driver_path": _clean(driver.get("ResolvedPath") or driver.get("PathName")),
                "driver_sha256": _sha256(driver.get("SHA256")),
                "metadata_status": _clean(row.get("MetadataStatus")),
                "metadata_error": _clean(driver.get("MetadataError")),
                "hash_status": _clean(row.get("HashStatus")),
                "row_outcome": _clean(row.get("RowOutcome")).upper(),
                "search_terms": _clean(row.get("SearchTerms")),
                "searched_search_terms": _clean(row.get("SearchedSearchTerms")),
                "unsearched_search_terms": _clean(row.get("UnsearchedSearchTerms")),
                "unsearched_search_reason": _clean(row.get("UnsearchedSearchReason")),
                "search_outcome": _clean(row.get("SearchOutcome")),
                "search_coverage": _clean(row.get("SearchCoverage")),
                "search_source": _clean(row.get("DriverSearchSources") or row.get("SearchSource")),
                "failed_search_terms": _clean(row.get("FailedSearchTerms")),
                "term_outcomes": term_outcomes,
            }
            existing = outcomes_by_index.get(record_index)
            if existing is not None and existing != outcome:
                raise CveAnalysisFailed(
                    "NVD analysis output disagrees about an inventory row's search outcomes."
                )
            outcomes_by_index[record_index] = outcome

        if len(outcomes_by_index) != len(drivers):
            raise CveAnalysisFailed(
                "NVD analysis output did not account for every inventory driver record."
            )
        return [
            outcomes_by_index[index]
            for index in range(1, len(drivers) + 1)
        ]

    def _write_input_snapshot(self, path: Path, drivers: List[Dict[str, Any]]) -> None:
        fields = list(INPUT_FIELDS)
        for driver in drivers:
            for key in driver:
                if key not in fields:
                    fields.append(key)
        self._write_csv(path, drivers, fields)

    @staticmethod
    def _inventory_scan(inventory: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        scan = inventory.get("latest_scan")
        if not isinstance(scan, dict):
            return None
        run_id = str(scan.get("run_id") or "")
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise CveAnalysisUnavailable("The latest successful inventory has an invalid scan ID.")
        return scan

    @staticmethod
    def _driver_metadata(row: Dict[str, Any], drivers: List[Dict[str, Any]]) -> Dict[str, Any]:
        digest = _sha256(row.get("DriverSHA256") or row.get("SHA256"))
        name = _driver_name(row).casefold()
        by_hash = [
            driver for driver in drivers
            if digest and _sha256(driver.get("SHA256")) == digest
        ]
        exact_name = next(
            (driver for driver in by_hash if _clean(driver.get("Name")).casefold() == name),
            None,
        )
        if exact_name:
            return exact_name
        if by_hash:
            return by_hash[0]
        return next(
            (driver for driver in drivers if _clean(driver.get("Name")).casefold() == name),
            {},
        )

    @staticmethod
    def _cpe_parts(value: Any) -> List[List[str]]:
        criteria = re.findall(r"cpe:2\.3:[^|;,\s]+", _clean(value), flags=re.IGNORECASE)
        parsed = []
        for item in criteria:
            parts = item.split(":")
            if len(parts) == 13 and parts[0].casefold() == "cpe" and parts[1] == "2.3":
                parsed.append(parts)
        return parsed

    @classmethod
    def _classification(cls, row: Dict[str, Any]) -> str:
        cve_id = _clean(row.get("CVE_ID"))
        analysis_status = _clean(row.get("AnalysisStatus")).upper()
        search_status = _clean(row.get("SearchStatus")).upper()
        assessment = _clean(row.get("DriverLevelAssessment")).upper()
        fetch_status = _clean(row.get("NVDFetchStatus")).upper()

        if analysis_status == "ANALYSIS_ERROR" or fetch_status == "NVD REQUEST FAILED AFTER RETRIES":
            return "INSUFFICIENT_EVIDENCE"
        if not cve_id:
            if analysis_status == "NO_CVE_KEYWORD_MATCH" or search_status == "SEARCHED_NO_RESULTS":
                return "NO_RELEVANT_MATCH"
            return "INSUFFICIENT_EVIDENCE"
        if assessment == "SAME_COMPONENT_POTENTIAL_RELEVANCE_REQUIRES_REVIEW":
            return "DRIVER_LEVEL_EVIDENCE"
        if assessment == "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW":
            return "DIFFERENT_COMPONENT_MATCH"
        if assessment == "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED":
            return "PRODUCT_LEVEL_MATCH"
        if fetch_status and fetch_status != "SUCCESS":
            return "INSUFFICIENT_EVIDENCE"

        cpes = cls._cpe_parts(
            row.get("NVD_CPE_Criteria")
            or row.get("CPECriteria")
            or row.get("NVD_Vulnerable_CPE_Criteria")
        )
        if not cpes:
            return "INSUFFICIENT_EVIDENCE"

        company = _tokens(row.get("CompanyName"))
        product_metadata = " ".join(
            _tokens(row.get(field))
            for field in ("ProductName", "OriginalFilename", "DisplayName", "DriverName")
        )
        vendor_match = False
        product_match = False
        for parts in cpes:
            vendor = _tokens(parts[3])
            product = _tokens(parts[4])
            if vendor and company and len(vendor) >= 4:
                vendor_match = vendor in company or company in vendor
            if product and len(product) >= 4:
                product_match = product in product_metadata
            if vendor_match and product_match:
                break

        if product_match:
            return "PRODUCT_LEVEL_MATCH"
        if vendor_match:
            return "VENDOR_LEVEL_MATCH"
        return "NO_RELEVANT_MATCH"

    @classmethod
    def _normalize_results(
        cls,
        base_rows: List[Dict[str, str]],
        drivers: List[Dict[str, Any]],
        evidence_rows: List[Dict[str, str]],
        driver_level_rows: List[Dict[str, str]],
    ) -> List[Dict[str, Any]]:
        evidence_by_key = {_record_key(row): row for row in evidence_rows}
        driver_level_by_key = {_record_key(row): row for row in driver_level_rows}
        output: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

        for base in base_rows:
            row: Dict[str, Any] = dict(base)
            metadata = cls._driver_metadata(row, drivers)
            row.update({
                "DriverName": _driver_name(row) or _clean(metadata.get("Name")),
                "DisplayName": _clean(metadata.get("DisplayName") or row.get("DisplayName")),
                "DriverPath": _clean(metadata.get("ResolvedPath") or metadata.get("PathName")),
                "CompanyName": _clean(metadata.get("CompanyName") or row.get("CompanyName")),
                "ProductName": _clean(metadata.get("ProductName") or row.get("ProductName")),
                "OriginalFilename": _clean(metadata.get("OriginalFilename") or row.get("OriginalFilename")),
                "FileVersion": _clean(metadata.get("FileVersion") or row.get("FileVersion")),
                "ProductVersion": _clean(metadata.get("ProductVersion")),
                "DriverSHA256": _sha256(metadata.get("SHA256") or row.get("DriverSHA256")),
                "SignatureStatus": _clean(metadata.get("SignatureStatus")),
                "SignerSubject": _clean(metadata.get("SignerSubject")),
            })

            key = _record_key(row)
            evidence = evidence_by_key.get(key, {})
            driver_evidence = driver_level_by_key.get(key, {})
            row.update(evidence)
            row.update(driver_evidence)

            row["Description"] = _clean(row.get("NVDDescription") or row.get("Description"))
            row["Published"] = _clean(row.get("NVDPublished") or row.get("Published"))
            row["LastModified"] = _clean(row.get("NVDLastModified") or row.get("LastModified"))
            row["CVSSScore"] = _clean(row.get("NVD_CVSSScore") or row.get("CVSSScore"))
            row["Severity"] = _clean(row.get("NVD_Severity") or row.get("Severity")).upper()
            row["CWE"] = _clean(row.get("NVD_CWE") or row.get("CWE"))
            row["References"] = _clean(row.get("NVD_References") or row.get("References"))
            row["NVD_URL"] = _clean(row.get("NVD_API_URL") or row.get("NVD_URL"))
            if not row["NVD_URL"] and _clean(row.get("CVE_ID")):
                row["NVD_URL"] = f"https://nvd.nist.gov/vuln/detail/{_clean(row.get('CVE_ID'))}"

            cpe_values = cls._cpe_parts(
                row.get("NVD_CPE_Criteria")
                or row.get("CPECriteria")
                or row.get("NVD_Vulnerable_CPE_Criteria")
            )
            if not _clean(row.get("AffectedVendor")):
                row["AffectedVendor"] = " ; ".join(dict.fromkeys(parts[3] for parts in cpe_values))
            if not _clean(row.get("AffectedProduct")):
                row["AffectedProduct"] = " ; ".join(dict.fromkeys(parts[4] for parts in cpe_values))
            versions = [
                parts[5] for parts in cpe_values
                if parts[5] not in {"", "*", "-"}
            ]
            version_details = _clean(row.get("AffectedVersionDetails"))
            for field, label in (
                ("versionStartIncluding", "startIncluding"),
                ("versionStartExcluding", "startExcluding"),
                ("versionEndIncluding", "endIncluding"),
                ("versionEndExcluding", "endExcluding"),
            ):
                values = re.findall(rf"{field}=([^|;]+)", version_details, flags=re.IGNORECASE)
                versions.extend(f"{label}={value.strip()}" for value in values if value.strip())
            row["AffectedVersion"] = _clean(row.get("AffectedVersion")) or " ; ".join(dict.fromkeys(versions))

            row["MatchClassification"] = cls._classification(row)
            row["ConfirmedVulnerable"] = "NO"
            row["HumanReviewRequired"] = (
                "NO" if row["MatchClassification"] == "NO_RELEVANT_MATCH" else "YES"
            )
            row["ValidationStatus"] = _clean(row.get("ValidationStatus") or row.get("ApplicabilityStatus"))
            row["Error"] = _clean(row.get("Error"))

            record_key = _record_key(row)
            existing = output.get(record_key)
            if existing is None:
                output[record_key] = row
            else:
                for field in (
                    "SearchTerm", "SearchSource", "DriverSearchSources", "FailedSearchTerms",
                    "SearchTerms", "SearchedSearchTerms", "UnsearchedSearchTerms",
                    "UnsearchedSearchReason", "References", "CWE", "AffectedVendor",
                    "AffectedProduct", "AffectedVersion",
                ):
                    values = list(dict.fromkeys(
                        value.strip()
                        for value in (str(existing.get(field) or "") + " ; " + str(row.get(field) or "")).split(" ; ")
                        if value.strip()
                    ))
                    existing[field] = " ; ".join(values)

        return list(output.values())

    @staticmethod
    def _summary(rows: List[Dict[str, Any]], driver_count: Optional[int] = None) -> Dict[str, int]:
        cve_rows = [row for row in rows if _clean(row.get("CVE_ID"))]
        cve_ids = {
            _clean(row.get("CVE_ID")).upper()
            for row in cve_rows
            if _clean(row.get("CVE_ID"))
        }
        cve_severity: Dict[str, str] = {}
        for row in cve_rows:
            cve_id = _clean(row.get("CVE_ID")).upper()
            severity = _clean(row.get("Severity")).upper()
            if cve_id and severity:
                cve_severity[cve_id] = severity

        def pairs(classification: str) -> int:
            return len({
                _record_key(row)
                for row in cve_rows
                if _clean(row.get("MatchClassification")).upper() == classification
            })

        review_drivers = {
            _driver_identity(row)
            for row in rows
            if _clean(row.get("HumanReviewRequired")).upper() == "YES"
        }
        unique_driver_count = len({_driver_identity(row) for row in rows if _driver_identity(row)})
        unique_cve_count = len(cve_ids)
        potential_pairs = len({
            _record_key(row)
            for row in cve_rows
            if _clean(row.get("ValidationStatus")).upper().startswith("POTENTIAL_")
            and _clean(row.get("ValidationStatus")).upper().endswith("_REQUIRES_REVIEW")
        })
        return {
            "total_drivers_analyzed": len(review_drivers) if driver_count is None else driver_count,
            "total_cve_records": len(cve_rows),
            "unique_cves": unique_cve_count,
            "critical": sum(value == "CRITICAL" for value in cve_severity.values()),
            "high": sum(value == "HIGH" for value in cve_severity.values()),
            "medium": sum(value == "MEDIUM" for value in cve_severity.values()),
            "low": sum(value == "LOW" for value in cve_severity.values()),
            "drivers_requiring_human_review": len(review_drivers),
            "product_level_matches": pairs("PRODUCT_LEVEL_MATCH"),
            "vendor_level_matches": pairs("VENDOR_LEVEL_MATCH"),
            "driver_level_evidence": pairs("DRIVER_LEVEL_EVIDENCE"),
            "different_component_matches": pairs("DIFFERENT_COMPONENT_MATCH"),
            "insufficient_evidence": pairs("INSUFFICIENT_EVIDENCE"),
            "analysis_errors": sum(
                _clean(row.get("AnalysisStatus")).upper() == "ANALYSIS_ERROR"
                for row in rows
            ),
            "confirmed_vulnerabilities": sum(
                _clean(row.get("ConfirmedVulnerable")).upper() == "YES"
                for row in rows
            ),
            "total_unique_cves": unique_cve_count,
            "validated_unique_cves": unique_cve_count,
            "potential_cve_driver_matches": potential_pairs,
            "confirmed_driver_vulnerabilities": sum(
                _clean(row.get("ConfirmedVulnerable")).upper() == "YES"
                for row in rows
            ),
            "total_records": len(rows),
            "unique_drivers": unique_driver_count,
        }

    @staticmethod
    def _charts(rows: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        def counts(field: str) -> List[Dict[str, Any]]:
            totals: Dict[str, int] = {}
            for row in rows:
                value = _clean(row.get(field)) or "NOT_AVAILABLE"
                totals[value] = totals.get(value, 0) + 1
            return [{"name": name, "value": count} for name, count in sorted(totals.items())]

        return {
            "severity": counts("Severity"),
            "applicability_status": counts("ApplicabilityStatus"),
            "validation_status": counts("ValidationStatus"),
        }

    def _run_stage(
        self,
        script: Path,
        label: str,
        environment: Dict[str, str],
        run_dir: Path,
    ) -> str:
        if not script.is_file():
            raise CveAnalysisFailed(f"The {label} script was not found: {script}")
        try:
            process = subprocess.run(
                [sys.executable, str(script)],
                cwd=str(self.project_root),
                env=environment,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.analysis_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise CveAnalysisFailed(f"{label} timed out after {self.analysis_timeout} seconds.") from error
        except OSError as error:
            raise CveAnalysisFailed(f"Could not start {label}: {error}") from error

        logs = run_dir / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        (logs / f"{label}.stdout.log").write_text(process.stdout or "", encoding="utf-8")
        (logs / f"{label}.stderr.log").write_text(process.stderr or "", encoding="utf-8")
        output = (process.stdout or "") + "\n" + (process.stderr or "")
        if process.returncode != 0:
            detail = (process.stderr or process.stdout or "Stage exited unsuccessfully.").strip()
            raise CveAnalysisFailed(f"{label} failed with exit code {process.returncode}: {detail[-2000:]}")
        return output

    def _execute_pipeline(
        self,
        drivers: List[Dict[str, Any]],
        device: Dict[str, Any],
        run_dir: Path,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
        inputs = run_dir / "inputs"
        output = run_dir / "output"
        inputs.mkdir(parents=True, exist_ok=True)
        output.mkdir(parents=True, exist_ok=True)
        input_csv = inputs / "drivers_enriched.csv"
        self._write_input_snapshot(input_csv, drivers)

        nvd_csv = output / "nvd_results.csv"
        validated_csv = output / "validated_cve_results.csv"
        applicability_csv = output / "applicability_results.csv"
        candidate_csv = output / "candidate_review.csv"
        evidence_csv = output / "cve_evidence_results.csv"
        driver_level_csv = output / "driver_level_results.csv"

        environment = os.environ.copy()
        environment.update({
            "BYOVD_NVD_INPUT_CSV": str(input_csv),
            "BYOVD_NVD_CACHE_DIR": str(self.nvd_cache_dir),
            "BYOVD_NVD_OUTPUT_CSV": str(nvd_csv),
            "BYOVD_NVD_LOG_FILE": str(run_dir / "logs" / "nvd_analysis.log"),
            "BYOVD_CVE_VALIDATION_INPUT_CSV": str(nvd_csv),
            "BYOVD_CVE_VALIDATION_OUTPUT_CSV": str(validated_csv),
            "BYOVD_CVE_VALIDATION_LOG_FILE": str(run_dir / "logs" / "cve_validation.log"),
            "BYOVD_CVE_OS_NAME": _clean(device.get("windows_version")),
            "BYOVD_CVE_OS_VERSION": _clean(device.get("windows_version_number")),
            "BYOVD_CVE_OS_BUILD": _clean(device.get("windows_build")),
            "BYOVD_CVE_OS_ARCHITECTURE": _clean(device.get("architecture")),
            "BYOVD_CVE_OS_RELEASE": "",
            "BYOVD_APPLICABILITY_INPUT_CSV": str(validated_csv),
            "BYOVD_APPLICABILITY_OUTPUT_CSV": str(applicability_csv),
            "BYOVD_APPLICABILITY_SUMMARY_CSV": str(output / "applicability_summary.csv"),
            "BYOVD_APPLICABILITY_DUPLICATES_CSV": str(output / "duplicate_driver_cve_records.csv"),
            "BYOVD_APPLICABILITY_LOG_FILE": str(run_dir / "logs" / "applicability_analysis.log"),
            "BYOVD_CANDIDATE_REVIEW_INPUT_CSV": str(applicability_csv),
            "BYOVD_CANDIDATE_REVIEW_OUTPUT_CSV": str(candidate_csv),
            "BYOVD_CANDIDATE_REVIEW_EXCLUDED_CSV": str(output / "excluded_keyword_noise.csv"),
            "BYOVD_CANDIDATE_REVIEW_LOG_FILE": str(run_dir / "logs" / "candidate_review.log"),
            "BYOVD_CVE_EVIDENCE_INPUT_CSV": str(candidate_csv),
            "BYOVD_CVE_EVIDENCE_OUTPUT_CSV": str(evidence_csv),
            "BYOVD_CVE_EVIDENCE_CACHE_DIR": str(self.evidence_cache_dir),
            "BYOVD_CVE_EVIDENCE_LOG_FILE": str(run_dir / "logs" / "cve_evidence_verification.log"),
            "BYOVD_DRIVER_LEVEL_INPUT_CSV": str(evidence_csv),
            "BYOVD_DRIVER_LEVEL_OUTPUT_CSV": str(driver_level_csv),
            "BYOVD_DRIVER_LEVEL_LOG_FILE": str(run_dir / "logs" / "driver_level_verification.log"),
        })

        self._run_stage(self.scripts["nvd"], "nvd_analysis", environment, run_dir)
        if not nvd_csv.is_file():
            raise CveAnalysisFailed("NVD analysis completed without producing its result file.")
        nvd_rows = self._read_csv(nvd_csv)
        self._run_stage(self.scripts["validator"], "cve_validation", environment, run_dir)
        if not validated_csv.is_file():
            raise CveAnalysisFailed("CVE validation completed without producing its result file.")
        self._run_stage(self.scripts["applicability"], "applicability_analysis", environment, run_dir)
        if not applicability_csv.is_file():
            raise CveAnalysisFailed("Applicability analysis completed without producing its result file.")
        self._run_stage(self.scripts["candidate_review"], "candidate_review", environment, run_dir)
        if not candidate_csv.is_file():
            raise CveAnalysisFailed("Candidate review completed without producing its result file.")
        candidates = self._read_csv(candidate_csv)

        evidence_rows: List[Dict[str, str]] = []
        driver_level_rows: List[Dict[str, str]] = []
        if candidates:
            self._run_stage(self.scripts["evidence"], "cve_evidence_verification", environment, run_dir)
            if not evidence_csv.is_file():
                raise CveAnalysisFailed("NVD evidence verification completed without producing its result file.")
            evidence_rows = self._read_csv(evidence_csv)
            failed_fetches = [
                row for row in evidence_rows
                if _clean(row.get("NVDFetchStatus")).casefold() == "nvd request failed after retries"
            ]
            if failed_fetches:
                raise CveAnalysisFailed(
                    f"NVD evidence retrieval failed for {len(failed_fetches)} candidate record(s)."
                )
            self._run_stage(self.scripts["driver_level"], "driver_level_verification", environment, run_dir)
            if not driver_level_csv.is_file():
                raise CveAnalysisFailed("Driver-level verification completed without producing its result file.")
            driver_level_rows = self._read_csv(driver_level_csv)

        base_rows = self._read_csv(applicability_csv)
        results = self._normalize_results(base_rows, drivers, evidence_rows, driver_level_rows)

        nvd_log = (run_dir / "logs" / "nvd_analysis.stdout.log").read_text(encoding="utf-8", errors="replace")
        evidence_log = ""
        for suffix in ("stdout", "stderr"):
            evidence_log_path = run_dir / "logs" / f"cve_evidence_verification.{suffix}.log"
            if evidence_log_path.exists():
                evidence_log += evidence_log_path.read_text(encoding="utf-8", errors="replace")
        cache_info = {
            "search_cache_hits": nvd_log.count("Cache hit for search term:"),
            "search_network_requests": nvd_log.count("Searching NVD:"),
            "cve_cache_hits": evidence_log.count("Using cached NVD record:"),
            "cve_network_requests": evidence_log.count("Requesting NVD record for"),
            "search_cache_directory": str(self.nvd_cache_dir),
            "cve_cache_directory": str(self.evidence_cache_dir),
            "cache_scope": "Shared NVD response caches keyed by search term or CVE ID; device results remain isolated.",
        }
        inventory_scan_id = str(
            (self._read_json(run_dir / "manifest.json") or {}).get("inventory_scan_id") or ""
        )
        if not inventory_scan_id:
            raise CveAnalysisFailed("The NVD results cannot be linked to an inventory scan ID.")
        driver_outcomes = self._driver_outcomes_from_nvd_rows(
            drivers,
            nvd_rows,
            inventory_scan_id,
        )
        coverage = self._summarize_coverage(driver_outcomes, inventory_scan_id)
        csv_outcomes = [
            {
                **outcome,
                "term_outcomes": json.dumps(outcome["term_outcomes"], separators=(",", ":")),
            }
            for outcome in driver_outcomes
        ]
        self._write_csv(output / "driver_search_outcomes.csv", csv_outcomes, DRIVER_OUTCOME_FIELDS)
        return results, cache_info, coverage

    @staticmethod
    def _error_rows(drivers: List[Dict[str, Any]], error: str) -> List[Dict[str, Any]]:
        return [
            {
                "DriverName": _clean(driver.get("Name")),
                "DisplayName": _clean(driver.get("DisplayName")),
                "DriverPath": _clean(driver.get("ResolvedPath") or driver.get("PathName")),
                "CompanyName": _clean(driver.get("CompanyName")),
                "ProductName": _clean(driver.get("ProductName")),
                "OriginalFilename": _clean(driver.get("OriginalFilename")),
                "FileVersion": _clean(driver.get("FileVersion")),
                "ProductVersion": _clean(driver.get("ProductVersion")),
                "DriverSHA256": _sha256(driver.get("SHA256")),
                "SignatureStatus": _clean(driver.get("SignatureStatus")),
                "SignerSubject": _clean(driver.get("SignerSubject")),
                "MatchClassification": "INSUFFICIENT_EVIDENCE",
                "ValidationStatus": "ANALYSIS_ERROR",
                "ConfirmedVulnerable": "NO",
                "HumanReviewRequired": "YES",
                "AnalysisStatus": "ANALYSIS_ERROR",
                "SearchStatus": "ANALYSIS_FAILED",
                "SearchCoverage": "ANALYSIS_FAILED",
                "SearchOutcome": "ANALYSIS_FAILED",
                "RowOutcome": "ANALYSIS_FAILED",
                "SearchSource": "",
                "MetadataStatus": (
                    "INCOMPLETE"
                    if driver.get("MetadataError")
                    or not (driver.get("ProductName") or driver.get("OriginalFilename"))
                    else "AVAILABLE"
                ),
                "HashStatus": (
                    "AVAILABLE" if _sha256(driver.get("SHA256")) else "MISSING_OR_INVALID"
                ),
                "Error": error,
            }
            for driver in drivers
        ]

    def _manifest(
        self,
        run_id: str,
        status: str,
        started_at: str,
        device: Dict[str, Any],
        scan: Optional[Dict[str, Any]],
        **extra: Any,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "run_id": run_id,
            "status": status,
            "started_at": started_at,
            "completed_at": _utc_now() if status != "running" else None,
            "device": device,
            "inventory_scan_id": (scan or {}).get("run_id"),
            "inventory_scan_completed_at": (scan or {}).get("completed_at"),
            "data_source": "Current device Driver Inventory + NVD CVE API + existing CVE validation pipeline",
        }
        payload.update(extra)
        return payload

    def analyze(self) -> Dict[str, Any]:
        allowed, reason = local_analysis_available(getattr(self, "scripts", {}).get("nvd"))
        if not allowed:
            raise CveAnalysisUnavailable(reason)
        if not self._analysis_lock.acquire(blocking=False):
            raise CveAnalysisInProgress("A CVE analysis is already running for this backend.")
        try:
            inventory = self.inventory_service.get_inventory()
            device = inventory.get("device")
            if not isinstance(device, dict):
                raise CveAnalysisUnavailable(str(
                    inventory.get("error")
                    or "Current-device Windows CVE analysis is unavailable on this backend."
                ))

            device_id = str(device.get("device_id") or "")
            root = self._device_root(device_id)
            scan = self._inventory_scan(inventory)
            drivers = list(inventory.get("drivers") or [])
            run_id = uuid.uuid4().hex
            started_at = _utc_now()
            run_dir = root / "runs" / run_id
            run_dir.mkdir(parents=True, exist_ok=False)
            manifest = self._manifest(run_id, "running", started_at, device, scan)
            self._write_json_atomic(run_dir / "manifest.json", manifest)
            self._write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})

            try:
                if scan is None:
                    raise CveAnalysisNoInventory(
                        "No completed Driver Inventory scan exists for this device. Run Driver Inventory first."
                    )

                if drivers:
                    results, cache_info, coverage = self._execute_pipeline(drivers, device, run_dir)
                else:
                    results, cache_info = [], {
                        "search_cache_hits": 0,
                        "search_network_requests": 0,
                        "cve_cache_hits": 0,
                        "cve_network_requests": 0,
                        "cache_scope": "No NVD requests were required for the empty inventory.",
                    }
                    coverage = self._summarize_coverage([], str(scan.get("run_id") or ""))
                    self._write_csv(
                        run_dir / "output" / "driver_search_outcomes.csv",
                        [],
                        DRIVER_OUTCOME_FIELDS,
                    )

                results_path = run_dir / "output" / "results.csv"
                self._write_csv(results_path, results, RESULT_FIELDS)
                completed_at = _utc_now()
                summary = self._summary(results, driver_count=len(drivers))
                manifest = self._manifest(
                    run_id,
                    "success",
                    started_at,
                    device,
                    scan,
                    completed_at=completed_at,
                    summary=summary,
                    coverage=coverage,
                    cache_info=cache_info,
                    result_count=len(results),
                    result_file="output/results.csv",
                    inventory_driver_count=len(drivers),
                    validation_status="success",
                )
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(root / "latest_success.json", {"run_id": run_id})
                self._write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})
                return self.get_current()
            except CveAnalysisRequestError as error:
                self._record_failed_run(run_dir, root, run_id, started_at, device, scan, drivers, error)
                raise
            except (OSError, UnicodeError, csv.Error, json.JSONDecodeError) as error:
                failure = CveAnalysisFailed(f"CVE analysis failed: {error}")
                self._record_failed_run(run_dir, root, run_id, started_at, device, scan, drivers, failure)
                raise failure from error
            except Exception as error:
                failure = CveAnalysisFailed(f"CVE analysis failed unexpectedly: {error}")
                self._record_failed_run(run_dir, root, run_id, started_at, device, scan, drivers, failure)
                raise failure from error
        finally:
            self._analysis_lock.release()

    def _record_failed_run(
        self,
        run_dir: Path,
        root: Path,
        run_id: str,
        started_at: str,
        device: Dict[str, Any],
        scan: Optional[Dict[str, Any]],
        drivers: List[Dict[str, Any]],
        error: Exception,
    ) -> None:
        message = str(error)
        error_rows = self._error_rows(drivers, message)
        results_path = run_dir / "output" / "results.csv"
        self._write_csv(results_path, error_rows, RESULT_FIELDS)
        inventory_scan_id = (scan or {}).get("run_id")
        failed_outcome = "ANALYSIS_FAILED"
        driver_outcomes = [
            {
                "inventory_record_id": f"{inventory_scan_id or 'unknown'}:{index}",
                "inventory_record_index": index,
                "inventory_scan_id": inventory_scan_id,
                "driver_name": _clean(driver.get("Name")),
                "driver_path": _clean(driver.get("ResolvedPath") or driver.get("PathName")),
                "driver_sha256": _sha256(driver.get("SHA256")),
                "metadata_status": (
                    "INCOMPLETE"
                    if driver.get("MetadataError")
                    or not (driver.get("ProductName") or driver.get("OriginalFilename"))
                    else "AVAILABLE"
                ),
                "metadata_error": _clean(driver.get("MetadataError")),
                "hash_status": (
                    "AVAILABLE" if _sha256(driver.get("SHA256")) else "MISSING_OR_INVALID"
                ),
                "row_outcome": failed_outcome,
                "search_terms": "",
                "searched_search_terms": "",
                "unsearched_search_terms": "",
                "unsearched_search_reason": "",
                "search_outcome": failed_outcome,
                "search_coverage": failed_outcome,
                "search_source": "",
                "failed_search_terms": "",
                "term_outcomes": [],
            }
            for index, driver in enumerate(drivers, start=1)
        ]
        coverage = self._summarize_coverage(
            driver_outcomes,
            inventory_scan_id,
            status_override="failed",
        )
        csv_outcomes = [
            {
                **outcome,
                "term_outcomes": json.dumps(outcome["term_outcomes"], separators=(",", ":")),
            }
            for outcome in driver_outcomes
        ]
        self._write_csv(
            run_dir / "output" / "driver_search_outcomes.csv",
            csv_outcomes,
            DRIVER_OUTCOME_FIELDS,
        )
        manifest = self._manifest(
            run_id,
            "failed",
            started_at,
            device,
            scan,
            completed_at=_utc_now(),
            error=message,
            summary=self._summary(error_rows, driver_count=len(drivers)),
            coverage=coverage,
            result_count=len(error_rows),
            result_file="output/results.csv",
            inventory_driver_count=len(drivers),
            validation_status="failed",
        )
        self._write_json_atomic(run_dir / "manifest.json", manifest)
        self._write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})
        logger.error("Device CVE analysis %s failed: %s", run_id, message)

    @staticmethod
    def _select_rows(
        rows: List[Dict[str, Any]],
        q: str,
        severity: str,
        validation: str,
    ) -> List[Dict[str, Any]]:
        query = q.strip().casefold()
        requested_severity = severity.strip().casefold()
        requested_validation = validation.strip().casefold()
        selected = []
        for row in rows:
            if requested_severity and _clean(row.get("Severity")).casefold() != requested_severity:
                continue
            validation_text = " ".join(
                _clean(row.get(field))
                for field in ("ValidationStatus", "ApplicabilityStatus", "MatchClassification")
            ).casefold()
            if requested_validation and requested_validation not in validation_text:
                continue
            searchable = " ".join(
                _clean(row.get(field))
                for field in (
                    "DriverName", "DisplayName", "DriverSHA256", "CVE_ID",
                    "ProductName", "CompanyName", "Description",
                )
            ).casefold()
            if query and query not in searchable:
                continue
            selected.append(row)
        return selected

    @staticmethod
    def _paginate(
        rows: List[Dict[str, Any]],
        page: int,
        page_size: int,
        sort_by: str,
        sort_dir: str,
    ) -> Dict[str, Any]:
        valid_keys = set(rows[0]) if rows else set(RESULT_FIELDS)
        key = sort_by if sort_by in valid_keys else "CVSSScore"
        descending = sort_dir.casefold() == "desc"
        if key == "CVSSScore":
            def sort_key(row: Dict[str, Any]) -> Tuple[bool, float]:
                try:
                    return (False, float(_clean(row.get(key))))
                except ValueError:
                    return (True, 0.0)
        else:
            def sort_key(row: Dict[str, Any]) -> Tuple[bool, str]:
                return (not bool(_clean(row.get(key))), _clean(row.get(key)).casefold())
        ordered = sorted(rows, key=sort_key, reverse=descending)
        total = len(ordered)
        total_pages = max(1, (total + page_size - 1) // page_size)
        start = (page - 1) * page_size
        return {
            "items": ordered[start:start + page_size],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
        }

    def _load_run_rows(self, root: Path, manifest: Dict[str, Any]) -> List[Dict[str, str]]:
        run_id = str(manifest.get("run_id") or "")
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise CveAnalysisUnavailable("The CVE analysis run contains an invalid run ID.")
        filename = str(manifest.get("result_file") or "output/results.csv")
        path = (root / "runs" / run_id / filename).resolve()
        run_root = (root / "runs" / run_id).resolve()
        if run_root not in path.parents:
            raise CveAnalysisUnavailable("The CVE analysis result path is invalid.")
        return self._read_csv(path)

    def get_current(
        self,
        q: str = "",
        severity: str = "",
        validation: str = "",
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "CVSSScore",
        sort_dir: str = "desc",
        include_all_rows: bool = False,
    ) -> Dict[str, Any]:
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        if device is None:
            return self._empty_response(
                "unsupported",
                str(inventory.get("error") or "Current-device Windows CVE analysis is unavailable."),
            )

        scan = self._inventory_scan(inventory)
        root = self._device_root(str(device.get("device_id") or ""))
        latest_success = self._read_manifest(root, "latest_success.json", str(device["device_id"]))
        latest_attempt = self._read_manifest(root, "latest_attempt.json", str(device["device_id"]))
        current_scan_id = str((scan or {}).get("run_id") or "")
        success_is_fresh = bool(
            latest_success
            and latest_success.get("inventory_scan_id") == current_scan_id
            and current_scan_id
        )
        failed_current_attempt = bool(
            latest_attempt
            and latest_attempt.get("status") == "failed"
            and latest_attempt.get("inventory_scan_id") == current_scan_id
            and current_scan_id
        )

        if scan is None:
            analysis_status = "no_inventory"
        elif latest_attempt and latest_attempt.get("status") == "running":
            analysis_status = "running"
        elif failed_current_attempt:
            analysis_status = "failed"
        elif success_is_fresh:
            analysis_status = "success"
        elif latest_success:
            analysis_status = "stale"
        else:
            analysis_status = "not_analyzed"

        selected_manifest = latest_success if scan else None
        if selected_manifest is None and failed_current_attempt:
            selected_manifest = latest_attempt
        rows = self._load_run_rows(root, selected_manifest) if selected_manifest else []
        filtered_rows = self._select_rows(rows, q, severity, validation)
        page_data = self._paginate(filtered_rows, page, page_size, sort_by, sort_dir)
        summary = (
            selected_manifest.get("summary")
            if selected_manifest and isinstance(selected_manifest.get("summary"), dict)
            else self._summary(rows, driver_count=0)
        )
        response = {
            **page_data,
            "data_source": "Current device Driver Inventory + NVD CVE API + existing CVE validation pipeline",
            "analysis_status": analysis_status,
            "is_fresh": success_is_fresh,
            "device": device,
            "inventory_scan": {
                "run_id": (scan or {}).get("run_id"),
                "completed_at": (scan or {}).get("completed_at"),
            } if scan else None,
            "results_inventory_scan_id": (selected_manifest or {}).get("inventory_scan_id"),
            "latest_analysis": latest_success,
            "latest_attempt": latest_attempt,
            "last_successful_analysis_at": (latest_success or {}).get("completed_at"),
            "summary": summary,
            "charts": self._charts(rows),
            "coverage": (selected_manifest or {}).get("coverage"),
            "cache_info": (selected_manifest or {}).get("cache_info"),
            "error": (
                (latest_attempt or {}).get("error")
                if latest_attempt and latest_attempt.get("status") == "failed"
                else None
            ),
            "interpretation_note": (
                "NVD search and CPE matches are research leads, not proof that a CVE affects "
                "the driver. ConfirmedVulnerable remains NO; uncertain applicability requires human review."
            ),
        }
        if include_all_rows:
            response["all_rows"] = rows
        return response

    @staticmethod
    def _empty_response(status: str, error: str) -> Dict[str, Any]:
        return {
            "items": [],
            "total": 0,
            "page": 1,
            "page_size": 25,
            "total_pages": 1,
            "data_source": "Current device Driver Inventory + NVD CVE API + existing CVE validation pipeline",
            "analysis_status": status,
            "is_fresh": False,
            "device": None,
            "inventory_scan": None,
            "results_inventory_scan_id": None,
            "latest_analysis": None,
            "latest_attempt": None,
            "last_successful_analysis_at": None,
            "summary": DeviceCveAnalysisService._summary([], driver_count=0),
            "charts": {"severity": [], "applicability_status": [], "validation_status": []},
            "coverage": None,
            "cache_info": None,
            "error": error,
            "interpretation_note": (
                "NVD search and CPE matches are research leads, not proof that a CVE affects "
                "the driver. ConfirmedVulnerable remains NO; uncertain applicability requires human review."
            ),
        }

    def list_runs(self, limit: int = 50) -> Dict[str, Any]:
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        if device is None:
            return {"device": None, "items": [], "total": 0}
        root = self._device_root(str(device.get("device_id") or ""))
        runs_dir = root / "runs"
        items = []
        if runs_dir.is_dir():
            for manifest_path in runs_dir.glob("*/manifest.json"):
                manifest = self._read_json(manifest_path)
                manifest_device = manifest.get("device") if manifest else None
                if manifest and isinstance(manifest_device, dict) and manifest_device.get("device_id") == device["device_id"]:
                    items.append(manifest)
        items.sort(
            key=lambda item: str(item.get("completed_at") or item.get("started_at") or ""),
            reverse=True,
        )
        return {"device": device, "items": items[:limit], "total": len(items)}

    def get_run(
        self,
        run_id: str,
        q: str = "",
        severity: str = "",
        validation: str = "",
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "CVSSScore",
        sort_dir: str = "desc",
    ) -> Dict[str, Any]:
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise CveRunNotFound("CVE analysis run was not found.")
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        if device is None:
            raise CveRunNotFound("CVE analysis run was not found for this device.")
        root = self._device_root(str(device.get("device_id") or ""))
        manifest = self._read_json(root / "runs" / run_id / "manifest.json")
        manifest_device = manifest.get("device") if manifest else None
        if not manifest or not isinstance(manifest_device, dict) or manifest_device.get("device_id") != device["device_id"]:
            raise CveRunNotFound("CVE analysis run was not found for this device.")
        rows = self._load_run_rows(root, manifest)
        filtered_rows = self._select_rows(rows, q, severity, validation)
        current_scan_id = str((inventory.get("latest_scan") or {}).get("run_id") or "")
        return {
            **self._paginate(filtered_rows, page, page_size, sort_by, sort_dir),
            "run": manifest,
            "is_current": bool(manifest.get("status") == "success" and manifest.get("inventory_scan_id") == current_scan_id),
        }

    def get_driver_evidence(self, driver_id: str) -> Dict[str, Any]:
        response = self.get_current(page=1, page_size=1)
        needle_hash = _sha256(driver_id)
        needle_name = driver_id.strip().casefold()
        if not isinstance(response.get("device"), dict):
            return {
                "device": None,
                "inventory_scan": None,
                "analysis_status": response.get("analysis_status"),
                "driver_id": driver_id,
                "items": [],
                "total": 0,
            }
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") or {}
        root = self._device_root(str(device.get("device_id") or ""))
        manifest = response.get("latest_analysis")
        latest_attempt = response.get("latest_attempt")
        if manifest is None and response.get("analysis_status") == "failed" and latest_attempt:
            manifest = latest_attempt
        rows = self._load_run_rows(root, manifest) if manifest else []
        if needle_hash:
            matches = [row for row in rows if _sha256(row.get("DriverSHA256")) == needle_hash]
        else:
            matches = [row for row in rows if _driver_name(row).casefold() == needle_name]
        return {
            "device": response.get("device"),
            "inventory_scan": response.get("inventory_scan"),
            "analysis_status": response.get("analysis_status"),
            "driver_id": driver_id,
            "items": matches,
            "total": len(matches),
        }

    def export_current(self) -> Tuple[str, str]:
        response = self.get_current(page=1, page_size=1)
        latest = response.get("latest_analysis")
        if not latest or not response.get("is_fresh"):
            raise CveAnalysisNoInventory(
                "There is no successful CVE analysis for the current inventory to export."
            )
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") or {}
        root = self._device_root(str(device.get("device_id") or ""))
        rows = self._load_run_rows(root, latest)
        stream = StringIO()
        writer = csv.DictWriter(stream, fieldnames=RESULT_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        hostname = re.sub(r"[^A-Za-z0-9_-]", "_", str(device.get("hostname") or "device"))
        return stream.getvalue(), f"device-cve-analysis-{hostname}-{latest['run_id']}.csv"


device_cve_analysis_service = DeviceCveAnalysisService()
