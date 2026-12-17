from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.device_cve_analysis import (
    CveAnalysisFailed,
    CveAnalysisNoInventory,
    DeviceCveAnalysisService,
)
from app.main import app
from app.routes import cves as cves_route


NVD_SCRIPT = PROJECT_ROOT / "vulnerability-analysis" / "nvd-analysis" / "nvd_analyzer.py"
SPEC = importlib.util.spec_from_file_location("byovd_nvd_analyzer", NVD_SCRIPT)
assert SPEC is not None and SPEC.loader is not None
nvd_analyzer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nvd_analyzer)
CVE_VALIDATOR_SCRIPT = PROJECT_ROOT / "vulnerability-analysis" / "cve-validation" / "cve_validator.py"
VALIDATOR_SPEC = importlib.util.spec_from_file_location("byovd_cve_validator", CVE_VALIDATOR_SCRIPT)
assert VALIDATOR_SPEC is not None and VALIDATOR_SPEC.loader is not None
cve_validator = importlib.util.module_from_spec(VALIDATOR_SPEC)
VALIDATOR_SPEC.loader.exec_module(cve_validator)

DEVICE_A = {
    "device_id": "a" * 32,
    "hostname": "DEVICE-A",
    "windows_version": "Microsoft Windows 11 Pro",
    "windows_version_number": "10.0.26100",
    "windows_build": "26100",
    "architecture": "64-bit",
}
DEVICE_B = {**DEVICE_A, "device_id": "b" * 32, "hostname": "DEVICE-B"}
DRIVER_SHA = "1" * 64


def _driver(name: str, sha: str = DRIVER_SHA) -> Dict[str, str]:
    path = f"C:\\Windows\\System32\\drivers\\{name}.sys"
    return {
        "Name": name,
        "DisplayName": f"{name} display",
        "State": "Running",
        "StartMode": "Auto",
        "PathName": path,
        "ResolvedPath": path,
        "PathExists": "Yes",
        "SHA256": sha,
        "FileVersion": "1.2.3.4",
        "ProductVersion": "1.2.3.4",
        "CompanyName": "Acme Inc.",
        "ProductName": "Acme Widget",
        "OriginalFilename": f"{name}.sys",
        "SignatureStatus": "Valid",
        "SignerSubject": "CN=Acme Inc.",
    }


class FakeInventoryService:
    def __init__(
        self,
        device: Dict[str, str],
        drivers: List[Dict[str, str]],
        scan_id: str | None = "inventory-scan-a",
    ) -> None:
        self.device = dict(device)
        self.drivers = [dict(driver) for driver in drivers]
        self.scan_id = scan_id

    def get_inventory(self) -> Dict[str, Any]:
        scan = {
            "run_id": self.scan_id,
            "status": "success",
            "completed_at": "2025-02-01T10:00:00+00:00",
        } if self.scan_id else None
        return {
            "device": dict(self.device),
            "latest_scan": scan,
            "drivers": [dict(driver) for driver in self.drivers],
            "error": None,
        }


def _cve_row(driver: Dict[str, str], cve_id: str = "CVE-2024-1234") -> Dict[str, str]:
    return {
        "DriverName": driver["Name"],
        "DisplayName": driver["DisplayName"],
        "DriverSHA256": driver["SHA256"],
        "CVE_ID": cve_id,
        "CVSSScore": "8.1",
        "Severity": "HIGH",
        "MatchClassification": "PRODUCT_LEVEL_MATCH",
        "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW",
        "ApplicabilityStatus": "PRODUCT_MATCH_REQUIRES_REVIEW",
        "HumanReviewRequired": "YES",
        "ConfirmedVulnerable": "NO",
    }


def _service(
    tmp_path: Path,
    device: Dict[str, str] = DEVICE_A,
    drivers: List[Dict[str, str]] | None = None,
    scan_id: str | None = "inventory-scan-a",
) -> tuple[DeviceCveAnalysisService, FakeInventoryService]:
    inventory = FakeInventoryService(
        device,
        drivers if drivers is not None else [_driver("AcmeDrv")],
        scan_id,
    )
    service = DeviceCveAnalysisService(inventory_service=inventory, project_root=tmp_path)
    return service, inventory


def test_current_scan_is_used_and_device_runs_are_isolated(tmp_path: Path):
    service_a, inventory_a = _service(tmp_path)
    service_b, _ = _service(tmp_path, DEVICE_B, [_driver("OtherDrv", "2" * 64)], "scan-b")

    service_a._execute_pipeline = lambda drivers, device, run_dir: (
        [_cve_row(drivers[0])],
        {"search_cache_hits": 1, "search_network_requests": 0},
        {"status": "complete", "searched_driver_records": 1, "not_searched_driver_records": 0},
    )  # type: ignore[method-assign]
    service_b._execute_pipeline = lambda drivers, device, run_dir: (
        [{
            **_cve_row(drivers[0]),
            "CVE_ID": "",
            "CVSSScore": "",
            "Severity": "",
            "MatchClassification": "NO_RELEVANT_MATCH",
            "HumanReviewRequired": "NO",
        }],
        {"search_cache_hits": 0, "search_network_requests": 1},
        {"status": "complete", "searched_driver_records": 1, "not_searched_driver_records": 0},
    )  # type: ignore[method-assign]

    result_a = service_a.analyze()
    result_b = service_b.analyze()

    assert result_a["device"]["hostname"] == "DEVICE-A"
    assert result_a["inventory_scan"]["run_id"] == "inventory-scan-a"
    assert result_a["latest_analysis"]["inventory_scan_id"] == "inventory-scan-a"
    assert result_a["last_successful_analysis_at"]
    assert result_a["summary"]["total_drivers_analyzed"] == 1
    assert result_a["items"][0]["CVE_ID"] == "CVE-2024-1234"
    assert result_b["device"]["hostname"] == "DEVICE-B"
    assert result_b["items"][0]["CVE_ID"] == ""
    assert service_a.get_current()["items"][0]["CVE_ID"] == "CVE-2024-1234"
    assert service_a.list_runs()["total"] == 1
    assert service_b.list_runs()["total"] == 1
    assert inventory_a.scan_id == "inventory-scan-a"


def test_failed_analysis_preserves_last_successful_run(tmp_path: Path):
    service, _ = _service(tmp_path)
    service._execute_pipeline = lambda drivers, device, run_dir: (
        [_cve_row(drivers[0])],
        {},
        {"status": "complete"},
    )  # type: ignore[method-assign]
    successful = service.analyze()
    successful_id = successful["latest_analysis"]["run_id"]

    def fail_pipeline(*args):
        raise CveAnalysisFailed("NVD is unavailable")

    service._execute_pipeline = fail_pipeline  # type: ignore[method-assign]
    with pytest.raises(CveAnalysisFailed, match="NVD is unavailable"):
        service.analyze()

    current = service.get_current()
    assert current["analysis_status"] == "failed"
    assert current["latest_analysis"]["run_id"] == successful_id
    assert current["items"][0]["CVE_ID"] == "CVE-2024-1234"
    assert current["latest_attempt"]["error"] == "NVD is unavailable"
    assert service.list_runs()["total"] == 2


def test_failed_analysis_after_new_inventory_keeps_old_results_marked_stale(tmp_path: Path):
    service, inventory = _service(tmp_path)
    service._execute_pipeline = lambda drivers, device, run_dir: (
        [_cve_row(drivers[0])],
        {},
        {"status": "complete"},
    )  # type: ignore[method-assign]
    successful = service.analyze()
    successful_id = successful["latest_analysis"]["run_id"]
    inventory.scan_id = "inventory-scan-new"

    def fail_pipeline(*args):
        raise CveAnalysisFailed("NVD unavailable")

    service._execute_pipeline = fail_pipeline  # type: ignore[method-assign]

    with pytest.raises(CveAnalysisFailed, match="NVD unavailable"):
        service.analyze()

    current = service.get_current()
    assert current["analysis_status"] == "failed"
    assert current["is_fresh"] is False
    assert current["latest_analysis"]["run_id"] == successful_id
    assert current["results_inventory_scan_id"] == "inventory-scan-a"
    assert current["items"][0]["CVE_ID"] == "CVE-2024-1234"


def test_inventory_change_marks_successful_analysis_stale(tmp_path: Path):
    service, inventory = _service(tmp_path)
    service._execute_pipeline = lambda drivers, device, run_dir: (
        [_cve_row(drivers[0])],
        {},
        {"status": "complete"},
    )  # type: ignore[method-assign]
    service.analyze()
    inventory.scan_id = "inventory-scan-new"

    current = service.get_current()

    assert current["analysis_status"] == "stale"
    assert current["is_fresh"] is False
    assert current["results_inventory_scan_id"] == "inventory-scan-a"


def test_no_completed_inventory_has_an_explicit_empty_state(tmp_path: Path):
    service, _ = _service(tmp_path, scan_id=None)

    with pytest.raises(CveAnalysisNoInventory, match="Run Driver Inventory first"):
        service.analyze()

    current = service.get_current()
    assert current["analysis_status"] == "no_inventory"
    assert current["items"] == []
    assert current["latest_analysis"] is None


def test_product_and_component_matches_remain_unconfirmed_and_missing_evidence_is_reviewed():
    drivers = [
        _driver("AcmeDrv"),
        _driver("OtherDrv", "2" * 64),
        _driver("UnknownDrv", ""),
    ]
    base_rows = [
        {
            "DriverName": "AcmeDrv",
            "DriverSHA256": DRIVER_SHA,
            "CVE_ID": "CVE-2024-1234",
            "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW",
            "CPECriteria": "cpe:2.3:a:acme_inc:acme_widget:1.0:*:*:*:*:*:*:*",
        },
        {
            "DriverName": "OtherDrv",
            "DriverSHA256": "2" * 64,
            "CVE_ID": "CVE-2024-1235",
            "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW",
            "CPECriteria": "cpe:2.3:a:other_vendor:other_product:1.0:*:*:*:*:*:*:*",
        },
        {
            "DriverName": "UnknownDrv",
            "DriverSHA256": "",
            "CVE_ID": "CVE-2024-1236",
            "ValidationStatus": "INSUFFICIENT_CPE_DATA_MANUAL_REVIEW",
            "CPECriteria": "",
        },
    ]
    evidence_rows = [
        {
            **base_rows[0],
            "NVDFetchStatus": "SUCCESS",
            "NVD_CPE_Criteria": base_rows[0]["CPECriteria"],
        },
        {
            **base_rows[1],
            "NVDFetchStatus": "SUCCESS",
            "NVD_CPE_Criteria": base_rows[1]["CPECriteria"],
        },
    ]
    driver_level_rows = [
        {
            **evidence_rows[0],
            "DriverLevelAssessment": "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED",
            "ConfirmedVulnerable": "NO",
        },
        {
            **evidence_rows[1],
            "DriverLevelAssessment": "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW",
            "ConfirmedVulnerable": "NO",
        },
    ]

    rows = DeviceCveAnalysisService._normalize_results(
        base_rows,
        drivers,
        evidence_rows,
        driver_level_rows,
    )
    by_name = {row["DriverName"]: row for row in rows}

    assert by_name["AcmeDrv"]["MatchClassification"] == "PRODUCT_LEVEL_MATCH"
    assert by_name["AcmeDrv"]["ConfirmedVulnerable"] == "NO"
    assert by_name["AcmeDrv"]["HumanReviewRequired"] == "YES"
    assert by_name["OtherDrv"]["MatchClassification"] == "DIFFERENT_COMPONENT_MATCH"
    assert by_name["UnknownDrv"]["MatchClassification"] == "INSUFFICIENT_EVIDENCE"
    assert by_name["UnknownDrv"]["DriverSHA256"] == ""
    assert by_name["UnknownDrv"]["HumanReviewRequired"] == "YES"


def test_applessd_cves_keep_product_and_different_component_evidence_separate():
    driver = _driver("AppleSSD")
    driver.update({"CompanyName": "Apple Inc.", "ProductName": "Boot Camp"})
    cpe = "cpe:2.3:a:apple_inc:boot_camp:1.0:*:*:*:*:*:*:*"
    base_rows = [
        {
            "DriverName": "AppleSSD",
            "DriverSHA256": DRIVER_SHA,
            "CVE_ID": cve_id,
            "CompanyName": "Apple Inc.",
            "ProductName": "Boot Camp",
            "CPECriteria": cpe,
            "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW",
        }
        for cve_id in ("CVE-2014-1253", "CVE-2021-30675")
    ]
    evidence_rows = [
        {**row, "NVDFetchStatus": "SUCCESS", "NVD_CPE_Criteria": cpe}
        for row in base_rows
    ]
    driver_level_rows = [
        {
            **evidence_rows[0],
            "DriverLevelAssessment": "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED",
            "ConfirmedVulnerable": "NO",
        },
        {
            **evidence_rows[1],
            "DriverLevelAssessment": "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW",
            "ConfirmedVulnerable": "NO",
        },
    ]

    rows = DeviceCveAnalysisService._normalize_results(
        base_rows,
        [driver],
        evidence_rows,
        driver_level_rows,
    )
    by_cve = {row["CVE_ID"]: row for row in rows}

    assert by_cve["CVE-2014-1253"]["MatchClassification"] == "PRODUCT_LEVEL_MATCH"
    assert by_cve["CVE-2021-30675"]["MatchClassification"] == "DIFFERENT_COMPONENT_MATCH"
    assert all(row["ConfirmedVulnerable"] == "NO" for row in rows)


def test_nvd_parser_returns_cvss_cwe_references_and_affected_product_versions():
    cve = {
        "id": "CVE-2024-1234",
        "published": "2024-01-01T00:00:00.000",
        "lastModified": "2024-02-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "A test vulnerability."}],
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {
                    "version": "3.1",
                    "baseScore": 8.1,
                    "baseSeverity": "HIGH",
                    "vectorString": "CVSS:3.1/test",
                }
            }]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-123"}]}],
        "references": [{"url": "https://example.test/advisory"}],
        "configurations": [{
            "nodes": [{
                "cpeMatch": [{
                    "criteria": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
                    "vulnerable": True,
                    "versionEndExcluding": "2.0",
                }]
            }]
        }],
    }

    result = nvd_analyzer.process_cve(cve, "Acme Widget")

    assert result["CVSSScore"] == 8.1
    assert result["Severity"] == "HIGH"
    assert result["CWE"] == "CWE-123"
    assert result["References"] == "https://example.test/advisory"
    assert result["AffectedVendor"] == "acme"
    assert result["AffectedProduct"] == "widget"
    assert result["AffectedVersion"] == "1.0 ; endExcluding=2.0"


def test_validator_compares_os_cpes_to_the_current_device_identity(monkeypatch):
    monkeypatch.setattr(cve_validator, "OS_NAME", "Microsoft Windows 10 Pro")
    windows_10 = cve_validator.parse_cpe(
        "cpe:2.3:o:microsoft:windows_10:22h2:*:*:*:*:*:*:*"
    )
    windows_11 = cve_validator.parse_cpe(
        "cpe:2.3:o:microsoft:windows_11:24h2:*:*:*:*:*:*:*"
    )

    assert cve_validator.is_detected_windows_cpe(windows_10)
    assert not cve_validator.is_detected_windows_cpe(windows_11)


def test_nvd_request_failure_is_not_reported_as_no_match(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(nvd_analyzer, "get_cache_path", lambda term: tmp_path / f"{term}.json")
    monkeypatch.setattr(
        nvd_analyzer,
        "search_nvd_with_source",
        lambda term, max_requests: (None, "FAILED", 1),
    )

    with pytest.raises(nvd_analyzer.NVDSearchError, match="failed after retries"):
        nvd_analyzer.analyse_drivers([_driver("AcmeDrv")])


def test_search_limit_is_reported_as_partial_coverage(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(nvd_analyzer, "MAX_UNIQUE_SEARCH_TERMS", 1)
    monkeypatch.setattr(nvd_analyzer, "get_cache_path", lambda term: tmp_path / f"{term}.json")
    monkeypatch.setattr(
        nvd_analyzer,
        "search_nvd_with_source",
        lambda term, max_requests: ({"vulnerabilities": []}, "CACHE", 0),
    )
    driver = _driver("AcmeDrv")

    rows = nvd_analyzer.analyse_drivers([driver])

    assert rows[0]["AnalysisStatus"] == "PARTIAL_NVD_SEARCH_REQUIRES_REVIEW"
    assert rows[0]["SearchCoverage"] == "PARTIAL"
    assert rows[0]["SearchOutcome"] == "PARTIALLY_SEARCHED_NO_MATCH"
    assert rows[0]["SearchStatus"] == "PARTIALLY_SEARCHED"
    assert rows[0]["RowOutcome"] == "PARTIAL"
    assert json.loads(rows[0]["SearchTermOutcomes"])[1]["outcome"] == "NOT_SEARCHED_TERM_LIMIT"
    assert DeviceCveAnalysisService._classification(rows[0]) == "INSUFFICIENT_EVIDENCE"


def test_cache_only_run_uses_cached_terms_without_nvd_requests(monkeypatch, tmp_path: Path):
    cached = {"vulnerabilities": []}
    monkeypatch.setattr(nvd_analyzer, "MAX_UNIQUE_SEARCH_TERMS", 10)
    monkeypatch.setattr(nvd_analyzer, "MAX_NETWORK_REQUESTS", 0)
    cached_path = tmp_path / "cached.json"
    cached_path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        nvd_analyzer,
        "get_cache_path",
        lambda term: cached_path if term == "Acme Widget" else tmp_path / "missing.json",
    )
    monkeypatch.setattr(
        nvd_analyzer,
        "load_cache",
        lambda term: cached if term == "Acme Widget" else None,
    )
    monkeypatch.setattr(
        nvd_analyzer.requests,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected NVD request")),
    )

    row = nvd_analyzer.analyse_drivers([_driver("AcmeDrv")])[0]

    assert row["SearchSource"] == "CACHE"
    assert row["SearchOutcome"] == "PARTIALLY_SEARCHED_NO_MATCH"
    assert row["SearchCoverage"] == "PARTIAL"
    assert row["SearchedSearchTerms"] == "Acme Widget"
    term_outcomes = json.loads(row["SearchTermOutcomes"])
    assert [term["outcome"] for term in term_outcomes] == [
        "SEARCHED",
        "NOT_SEARCHED_NETWORK_LIMIT",
    ]
    assert term_outcomes[0]["source"] == "CACHE"


def test_partial_nvd_failure_is_reported_separately_from_no_match(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(nvd_analyzer, "MAX_UNIQUE_SEARCH_TERMS", 10)
    monkeypatch.setattr(nvd_analyzer, "get_cache_path", lambda term: tmp_path / f"{term}.json")
    outcomes = iter([
        ({"vulnerabilities": []}, "CACHE", 0),
        (None, "FAILED", 1),
    ])
    monkeypatch.setattr(
        nvd_analyzer,
        "search_nvd_with_source",
        lambda term, max_requests: next(outcomes),
    )

    row = nvd_analyzer.analyse_drivers([_driver("AcmeDrv")])[0]

    assert row["SearchCoverage"] == "PARTIAL"
    assert row["SearchOutcome"] == "PARTIALLY_SEARCHED_NO_MATCH"
    assert row["SearchStatus"] == "PARTIALLY_SEARCHED"
    assert row["RowOutcome"] == "FAILED"
    assert row["FailedSearchTerms"] == "AcmeDrv"
    assert [term["outcome"] for term in json.loads(row["SearchTermOutcomes"])] == [
        "SEARCHED",
        "FAILED",
    ]


def test_cve_result_records_its_source_and_driver_records_all_sources(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(nvd_analyzer, "MAX_UNIQUE_SEARCH_TERMS", 10)
    monkeypatch.setattr(nvd_analyzer, "get_cache_path", lambda term: tmp_path / f"{term}.json")
    response = {"vulnerabilities": [{"cve": {"id": "CVE-2024-1234"}}]}
    outcomes = iter([
        (response, "CACHE", 0),
        ({"vulnerabilities": []}, "NVD", 1),
    ])
    monkeypatch.setattr(
        nvd_analyzer,
        "search_nvd_with_source",
        lambda term, max_requests: next(outcomes),
    )

    row = nvd_analyzer.analyse_drivers([_driver("AcmeDrv")])[0]

    assert row["CVE_ID"] == "CVE-2024-1234"
    assert row["SearchSource"] == "CACHE"
    assert row["DriverSearchSources"] == "CACHE ; NVD"
    assert row["RowOutcome"] == "SEARCHED"
    assert [term["source"] for term in json.loads(row["SearchTermOutcomes"])] == ["CACHE", "NVD"]


def test_437_duplicate_inventory_records_each_receive_a_search_outcome(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(nvd_analyzer, "MAX_UNIQUE_SEARCH_TERMS", 0)
    monkeypatch.setattr(nvd_analyzer, "MAX_NETWORK_REQUESTS", 0)
    monkeypatch.setattr(nvd_analyzer, "get_cache_path", lambda term: tmp_path / f"{term}.json")
    monkeypatch.setattr(
        nvd_analyzer,
        "search_nvd_with_source",
        lambda term, max_requests: ({"vulnerabilities": []}, "CACHE", 0),
    )
    drivers = []
    for index in range(432):
        driver = _driver(f"Fixture{index:03d}", f"{index + 1:064x}")
        driver["ProductName"] = f"Acme Product {index:03d}"
        drivers.append(driver)
    drivers.extend(dict(drivers[index]) for index in range(5))
    identities = {
        (driver["Name"], driver["SHA256"])
        for driver in drivers
    }
    assert len(drivers) == 437
    assert len(identities) == 432
    assert len(drivers) - len(identities) == 5

    rows = nvd_analyzer.analyse_drivers(drivers)
    driver_outcomes = DeviceCveAnalysisService._driver_outcomes_from_nvd_rows(
        drivers,
        rows,
        "inventory-scan-fixture",
    )
    coverage = DeviceCveAnalysisService._summarize_coverage(
        driver_outcomes,
        "inventory-scan-fixture",
    )

    assert len(rows) == 437
    assert [row["InventoryRecordIndex"] for row in rows] == list(range(1, 438))
    assert all(row["RowOutcome"] == "SEARCHED" for row in rows)
    assert all(len(json.loads(row["SearchTermOutcomes"])) == 2 for row in rows)
    assert len(driver_outcomes) == 437
    assert len({outcome["inventory_record_id"] for outcome in driver_outcomes}) == 437
    assert coverage["total_inventory_records"] == 437
    assert coverage["searched_driver_records"] == 437
    assert sum(coverage["row_outcome_counts"].values()) == 437


def test_zero_inventory_has_a_valid_zero_row_coverage_summary(tmp_path: Path, monkeypatch):
    service, _ = _service(tmp_path, drivers=[])
    result = service.analyze()

    assert result["coverage"]["accounting_version"] == 2
    assert result["coverage"]["total_inventory_records"] == 0
    assert result["coverage"]["driver_outcomes"] == []
    assert sum(result["coverage"]["row_outcome_counts"].values()) == 0
    assert result["coverage"]["status"] == "complete"

    monkeypatch.setattr(cves_route, "device_cve_analysis_service", service)
    response = TestClient(app).get("/api/cves/summary")
    assert response.status_code == 200
    assert response.json()["coverage"]["total_inventory_records"] == 0
    assert response.json()["coverage"]["driver_outcomes"] == []


def test_missing_hash_and_metadata_are_explicit(monkeypatch, tmp_path: Path):
    driver = _driver("NoMetadata", "")
    driver.update({
        "ProductName": "",
        "OriginalFilename": "",
        "MetadataError": "file path missing",
    })
    monkeypatch.setattr(nvd_analyzer, "get_cache_path", lambda term: tmp_path / f"{term}.json")

    row = nvd_analyzer.analyse_drivers([driver])[0]

    assert row["SearchOutcome"] == "NO_SEARCH_TERM"
    assert row["SearchCoverage"] == "NO_SEARCH_TERM"
    assert row["RowOutcome"] == "MISSING_METADATA"
    assert row["HashStatus"] == "MISSING_OR_INVALID"
    assert row["MetadataStatus"] == "INCOMPLETE"
    assert row["SearchSource"] == ""


def test_nvd_network_attempts_are_bounded_by_configured_budget(monkeypatch):
    calls = []
    monkeypatch.setattr(nvd_analyzer, "load_cache", lambda term: None)
    monkeypatch.setattr(nvd_analyzer.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(nvd_analyzer, "REQUEST_DELAY_SECONDS", 0)
    monkeypatch.setattr(nvd_analyzer, "_last_nvd_request_at", 0)
    monkeypatch.setattr(
        nvd_analyzer.requests,
        "get",
        lambda *args, **kwargs: calls.append(kwargs) or type(
            "Response",
            (),
            {"status_code": 429},
        )(),
    )

    payload, source, requests_used = nvd_analyzer.search_nvd_with_source("Acme", 1)

    assert payload is None
    assert source == "FAILED"
    assert requests_used == 1
    assert len(calls) == 1


def test_cached_nvd_search_does_not_make_a_network_request(monkeypatch):
    cached = {"vulnerabilities": []}
    monkeypatch.setattr(nvd_analyzer, "load_cache", lambda term: cached)
    monkeypatch.setattr(
        nvd_analyzer.requests,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected NVD request")),
    )

    assert nvd_analyzer.search_nvd("Acme Widget") is cached


def test_nvd_search_respects_rate_limit_between_uncached_requests(monkeypatch):
    waits: List[float] = []
    times = iter([100.0, 100.0])
    response = type("Response", (), {
        "status_code": 200,
        "raise_for_status": lambda self: None,
        "json": lambda self: {"vulnerabilities": []},
    })()
    monkeypatch.setattr(nvd_analyzer, "load_cache", lambda term: None)
    monkeypatch.setattr(nvd_analyzer, "save_cache", lambda term, data: None)
    monkeypatch.setattr(nvd_analyzer.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(nvd_analyzer.time, "sleep", waits.append)
    monkeypatch.setattr(nvd_analyzer.requests, "get", lambda *args, **kwargs: response)
    monkeypatch.setattr(nvd_analyzer, "_last_nvd_request_at", 95.0)

    assert nvd_analyzer.search_nvd("Acme Widget") == {"vulnerabilities": []}
    assert waits == [1.0]


def test_existing_pipeline_runs_from_isolated_snapshot_using_nvd_caches(
    tmp_path: Path,
    monkeypatch,
):
    driver = _driver("AcmeDrv")
    driver["OriginalFilename"] = "AcmeDrv.sys"
    inventory = FakeInventoryService(DEVICE_A, [driver, dict(driver)])
    service = DeviceCveAnalysisService(inventory_service=inventory, project_root=tmp_path)
    service.scripts = {
        "nvd": NVD_SCRIPT,
        "validator": PROJECT_ROOT / "vulnerability-analysis" / "cve-validation" / "cve_validator.py",
        "applicability": PROJECT_ROOT / "vulnerability-analysis" / "cve-validation" / "applicability_analyzer.py",
        "candidate_review": PROJECT_ROOT / "vulnerability-analysis" / "cve-validation" / "candidate_review.py",
        "evidence": PROJECT_ROOT / "vulnerability-analysis" / "cve-validation" / "cve_evidence_verifier.py",
        "driver_level": PROJECT_ROOT / "vulnerability-analysis" / "cve-validation" / "driver_level_verifier.py",
    }
    service.nvd_cache_dir = tmp_path / "shared-nvd-cache"
    service.evidence_cache_dir = tmp_path / "shared-cve-cache"

    cve = {
        "id": "CVE-2024-1234",
        "published": "2024-01-01T00:00:00.000",
        "lastModified": "2024-02-01T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "AcmeDrv.sys has a test issue."}],
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {
                    "version": "3.1",
                    "baseScore": 8.1,
                    "baseSeverity": "HIGH",
                    "vectorString": "CVSS:3.1/test",
                }
            }]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-123"}]}],
        "references": [{"url": "https://example.test/advisory"}],
        "configurations": [{
            "nodes": [{
                "operator": "OR",
                "cpeMatch": [{
                    "criteria": "cpe:2.3:a:acme_inc:acme_widget:1.0:*:*:*:*:*:*:*",
                    "vulnerable": True,
                    "versionEndExcluding": "2.0",
                }],
            }],
        }],
    }
    response = {"vulnerabilities": [{"cve": cve}]}
    service.nvd_cache_dir.mkdir(parents=True)
    for term in ("Acme Widget", "AcmeDrv"):
        digest = hashlib.sha256(term.casefold().encode("utf-8")).hexdigest()
        (service.nvd_cache_dir / f"{digest}.json").write_text(json.dumps(response), encoding="utf-8")
    service.evidence_cache_dir.mkdir(parents=True)
    (service.evidence_cache_dir / "CVE-2024-1234.json").write_text(json.dumps(response), encoding="utf-8")

    result = service.analyze()

    assert result["analysis_status"] == "success"
    assert result["latest_analysis"]["inventory_scan_id"] == "inventory-scan-a"
    assert result["summary"]["total_drivers_analyzed"] == 2
    assert result["summary"]["unique_cves"] == 1
    assert result["summary"]["total_cve_records"] == 1
    assert result["coverage"]["total_inventory_records"] == 2
    assert result["coverage"]["searched_driver_records"] == 2
    assert len(result["coverage"]["driver_outcomes"]) == 2
    assert {
        outcome["inventory_scan_id"]
        for outcome in result["coverage"]["driver_outcomes"]
    } == {"inventory-scan-a"}
    assert result["items"][0]["CVE_ID"] == "CVE-2024-1234"
    assert result["items"][0]["CWE"] == "CWE-123"
    assert result["items"][0]["References"] == "https://example.test/advisory"
    assert result["items"][0]["DriverPath"].endswith("AcmeDrv.sys")
    assert result["items"][0]["SearchSource"] == "CACHE"
    assert result["items"][0]["SearchOutcome"] == "SEARCHED_WITH_MATCHES"
    assert result["items"][0]["ConfirmedVulnerable"] == "NO"
    assert result["items"][0]["MatchClassification"] == "DRIVER_LEVEL_EVIDENCE"
    assert result["items"][0]["DriverComponentAssessment"] == "DRIVER_FILENAME_MATCH_REQUIRES_FURTHER_VERIFICATION"
    assert "AcmeDrv.sys" in result["items"][0]["CVEReferencedDriverFiles"]
    assert result["cache_info"]["search_cache_hits"] == 2
    assert result["cache_info"]["cve_cache_hits"] == 1
    run_root = (
        tmp_path / "monitoring" / "device-inventory" / DEVICE_A["device_id"]
        / "cve-analysis" / "runs" / result["latest_analysis"]["run_id"]
    )
    assert (run_root / "output" / "driver_search_outcomes.csv").is_file()
    with (run_root / "output" / "driver_search_outcomes.csv").open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as stream:
        outcomes = list(csv.DictReader(stream))
    assert len(outcomes) == 2
    assert {row["inventory_scan_id"] for row in outcomes} == {"inventory-scan-a"}
    monkeypatch.setattr(cves_route, "device_cve_analysis_service", service)
    serialized_coverage = TestClient(app).get("/api/cves/summary").json()["coverage"]
    assert serialized_coverage["accounting_version"] == 2
    assert serialized_coverage["total_inventory_records"] == 2
    assert len(serialized_coverage["driver_outcomes"]) == 2
    assert serialized_coverage["driver_outcomes"][0]["term_outcomes"][0]["source"] == "CACHE"


def test_cve_api_uses_device_runs_and_preserves_paginated_response_shape(tmp_path: Path, monkeypatch):
    service, _ = _service(tmp_path)
    monkeypatch.setattr(cves_route, "device_cve_analysis_service", service)

    client = TestClient(app)
    response = client.get("/api/cves")
    summary = client.get("/api/cves/summary")

    assert response.status_code == 200
    assert response.json()["items"] == []
    assert response.json()["analysis_status"] == "not_analyzed"
    assert {"total", "page", "page_size", "total_pages", "summary", "charts"} <= set(response.json())
    assert summary.status_code == 200
    assert summary.json()["device"]["hostname"] == "DEVICE-A"
    assert client.get("/api/cves/runs").status_code == 200
