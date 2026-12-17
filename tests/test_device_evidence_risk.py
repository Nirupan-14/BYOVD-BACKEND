from __future__ import annotations

import csv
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

from app.main import app
from app.routes import evidence as evidence_route
from app.routes import risk as risk_route
from app.routes import data_status as data_status_route
import app.services.analytics as analytics
import app.services.data_loader as data_loader
from app.services.device_blocklist_analysis import DeviceBlocklistAnalysisService
from app.services.device_cve_analysis import DeviceCveAnalysisService
from app.services.device_evidence_risk import (
    DeviceEvidenceRiskService,
    RiskAssessmentUnavailable,
)
import app.services.device_evidence_risk as evidence_risk_module


DEVICE = {
    "device_id": "a" * 32,
    "hostname": "DEVICE-A",
    "windows_version": "Windows 11 Pro",
    "windows_version_number": "10.0.26100",
    "windows_build": "26100",
    "architecture": "64-bit",
}
SCAN_ID = "inventory-scan-current"
HASHES = [f"{number:064x}" for number in range(1, 10)]


def _driver(name: str, digest: str) -> Dict[str, str]:
    return {
        "Name": name,
        "DisplayName": f"{name} display",
        "State": "Running",
        "StartMode": "Auto",
        "PathName": f"C:\\Windows\\System32\\drivers\\{name}.sys",
        "ResolvedPath": f"C:\\Windows\\System32\\drivers\\{name}.sys",
        "PathExists": "Yes",
        "SHA256": digest,
        "FileVersion": "1.2.3.4",
        "ProductVersion": "1.2.3.4",
        "CompanyName": "Research Test",
        "ProductName": "Test Product",
        "OriginalFilename": f"{name}.sys",
        "SignatureStatus": "Valid",
        "SignerSubject": "CN=Research Test",
        "MetadataError": "",
    }


class FakeInventoryService:
    def __init__(self, rows: List[Dict[str, str]], scan_id: str = SCAN_ID) -> None:
        self.rows = [dict(row) for row in rows]
        self.scan_id = scan_id

    def get_inventory(self) -> Dict[str, Any]:
        scan = {
            "run_id": self.scan_id,
            "status": "success",
            "completed_at": "2026-12-13T10:00:00+00:00",
        } if self.scan_id else None
        return {
            "device": dict(DEVICE),
            "latest_scan": scan,
            "drivers": [dict(row) for row in self.rows],
            "scan_status": "success" if scan else "not_scanned",
            "error": None,
        }


def _write_csv(path: Path, rows: List[Dict[str, Any]], fields: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _save_run(root: Path, run_id: str, manifest: Dict[str, Any], rows: List[Dict[str, Any]], fields: List[str], output_name: str = "results.csv") -> None:
    run_root = root / "runs" / run_id
    result_path = run_root / ("output" if output_name.startswith("output/") else "") / Path(output_name).name
    _write_csv(result_path, rows, fields)
    (run_root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "latest_success.json").write_text(json.dumps({"run_id": run_id}), encoding="utf-8")


def _fixtures(tmp_path: Path):
    rows = [
        _driver("DirectDrv", HASHES[0]),
        _driver("ProductDrv", HASHES[1]),
        _driver("VendorDrv", HASHES[2]),
        _driver("DifferentDrv", HASHES[3]),
        _driver("InsufficientDrv", HASHES[4]),
        _driver("NoMatchDrv", HASHES[5]),
        _driver("BlocklistDrv", HASHES[6]),
        _driver("MissingHashDrv", ""),
        _driver("DirectDrv", HASHES[0]),
    ]
    rows[7]["MetadataError"] = "Version metadata unavailable"
    inventory = FakeInventoryService(rows)
    blocklist_service = DeviceBlocklistAnalysisService(inventory_service=inventory, project_root=tmp_path)
    cve_service = DeviceCveAnalysisService(inventory_service=inventory, project_root=tmp_path)
    service = DeviceEvidenceRiskService(
        inventory_service=inventory,
        blocklist_service=blocklist_service,
        cve_service=cve_service,
        project_root=tmp_path,
    )

    blocklist_root = blocklist_service._device_root(DEVICE["device_id"])
    blocklist_rows = []
    for driver in rows:
        is_match = driver["Name"] == "BlocklistDrv"
        blocklist_rows.append({
            "Name": driver["Name"],
            "SHA256": driver["SHA256"],
            "AnalysisStatus": "MATCH_FOUND" if is_match else ("MISSING_OR_INVALID_SHA256" if not driver["SHA256"] else "NO_MATCH_FOUND"),
            "MatchFound": "true" if is_match else ("unknown" if not driver["SHA256"] else "false"),
            "MatchedRuleID": "rule-1" if is_match else "",
            "MatchedFriendlyName": "Test deny rule" if is_match else "",
        })
    blocklist_id = "blocklist-current"
    _save_run(
        blocklist_root,
        blocklist_id,
        {
            "run_id": blocklist_id,
            "status": "success",
            "device": DEVICE,
            "inventory_scan_id": SCAN_ID,
            "summary": {},
        },
        blocklist_rows,
        ["Name", "SHA256", "AnalysisStatus", "MatchFound", "MatchedRuleID", "MatchedFriendlyName"],
    )

    cve_root = cve_service._device_root(DEVICE["device_id"])
    classifications = {
        "DirectDrv": ("DRIVER_LEVEL_EVIDENCE", "SAME_COMPONENT_POTENTIAL_RELEVANCE_REQUIRES_REVIEW"),
        "ProductDrv": ("PRODUCT_LEVEL_MATCH", "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED"),
        "VendorDrv": ("VENDOR_LEVEL_MATCH", ""),
        "DifferentDrv": ("DIFFERENT_COMPONENT_MATCH", "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW"),
        "InsufficientDrv": ("INSUFFICIENT_EVIDENCE", ""),
        "NoMatchDrv": ("NO_RELEVANT_MATCH", ""),
    }
    cve_rows = []
    driver_level_rows = []
    for driver in rows:
        if driver["Name"] not in classifications:
            continue
        classification, assessment = classifications[driver["Name"]]
        row = {
            "DriverName": driver["Name"],
            "DriverSHA256": driver["SHA256"],
            "CVE_ID": f"CVE-2026-{len(cve_rows) + 1:04d}",
            "Description": f"Research record for {driver['Name']}.",
            "References": "https://example.test/reference",
            "NVD_URL": "https://nvd.nist.gov/vuln/detail/CVE-2026-1000",
            "Severity": "HIGH",
            "MatchClassification": classification,
            "DriverLevelAssessment": assessment,
            "ValidationStatus": "REQUIRES_REVIEW",
            "ApplicabilityStatus": "UNKNOWN",
            "DriverLevelEvidenceNote": "Review this candidate manually.",
            "ConfirmedVulnerable": "NO",
            "HumanReviewRequired": "YES",
        }
        cve_rows.append(row)
        if assessment:
            driver_level_rows.append(row)
    coverage = {
        "accounting_version": 2,
        "status": "complete",
        "inventory_scan_id": SCAN_ID,
        "total_inventory_records": len(rows),
        "driver_outcomes": [
            {
                "inventory_record_index": index,
                "inventory_record_id": f"{SCAN_ID}:{index}",
                "inventory_scan_id": SCAN_ID,
                "metadata_status": "INCOMPLETE" if not driver["CompanyName"] else "AVAILABLE",
                "hash_status": "AVAILABLE" if driver["SHA256"] else "MISSING_OR_INVALID",
                "row_outcome": "MISSING_METADATA" if not driver["SHA256"] else "SEARCHED",
                "search_source": "CACHE",
                "term_outcomes": [],
            }
            for index, driver in enumerate(rows, start=1)
        ],
    }
    cve_id = "cve-current"
    cve_manifest = {
        "run_id": cve_id,
        "status": "success",
        "device": DEVICE,
        "inventory_scan_id": SCAN_ID,
        "result_file": "output/results.csv",
        "coverage": coverage,
        "summary": {},
    }
    _save_run(
        cve_root,
        cve_id,
        cve_manifest,
        cve_rows,
        list(cve_rows[0].keys()),
        "output/results.csv",
    )
    run_root = cve_root / "runs" / cve_id / "output"
    _write_csv(run_root / "driver_level_results.csv", driver_level_rows, list(cve_rows[0].keys()))
    _write_csv(run_root / "candidate_review.csv", cve_rows, list(cve_rows[0].keys()))
    _write_csv(run_root / "cve_evidence_results.csv", cve_rows, list(cve_rows[0].keys()))
    return service, inventory, blocklist_root, cve_root, blocklist_id, cve_id


def test_evidence_keeps_classifications_blocklist_flags_and_duplicate_inventory_rows(tmp_path: Path):
    service, _, _, _, _, _ = _fixtures(tmp_path)

    result = service.get_evidence(page=1, page_size=50)
    by_name = {}
    for row in result["items"]:
        by_name.setdefault(row["Name"], []).append(row)

    assert result["total"] == 9
    assert len(by_name["DirectDrv"]) == 2
    assert by_name["DirectDrv"][0]["EvidenceClassification"] == "DRIVER_LEVEL_EVIDENCE"
    assert by_name["ProductDrv"][0]["EvidenceClassification"] == "PRODUCT_LEVEL_MATCH"
    assert by_name["VendorDrv"][0]["EvidenceClassification"] == "VENDOR_LEVEL_MATCH"
    assert by_name["DifferentDrv"][0]["EvidenceClassification"] == "DIFFERENT_COMPONENT_MATCH"
    assert by_name["InsufficientDrv"][0]["EvidenceClassification"] == "INSUFFICIENT_EVIDENCE"
    assert by_name["NoMatchDrv"][0]["EvidenceClassification"] == "NO_RELEVANT_MATCH"
    assert by_name["BlocklistDrv"][0]["BlocklistMatch"] == "YES"
    assert "BLOCKLIST_HASH_MATCH" in by_name["BlocklistDrv"][0]["EvidenceClassifications"]
    assert "MISSING_OR_INVALID_SHA256" in by_name["MissingHashDrv"][0]["EvidenceClassifications"]
    assert by_name["MissingHashDrv"][0]["MissingMetadata"] is True
    assert result["summary"]["total_drivers"] == 9
    assert result["summary"]["blocklist_hash_matches"] == 1


def test_stale_blocklist_is_excluded_and_missing_cve_source_is_incomplete(tmp_path: Path):
    service, _, blocklist_root, cve_root, _, _ = _fixtures(tmp_path)
    stale_manifest_path = blocklist_root / "runs" / "blocklist-current" / "manifest.json"
    stale_manifest = json.loads(stale_manifest_path.read_text(encoding="utf-8"))
    stale_manifest["inventory_scan_id"] = "older-inventory-scan"
    stale_manifest_path.write_text(json.dumps(stale_manifest), encoding="utf-8")

    evidence = service.get_evidence(page=1, page_size=50)
    blocklisted = next(row for row in evidence["items"] if row["Name"] == "BlocklistDrv")
    assert blocklisted["BlocklistMatch"] == "UNKNOWN"
    assert not evidence["blocklist_analysis"]["is_fresh"]
    assert any("excluded from evidence correlation" in warning for warning in evidence["warnings"])

    (cve_root / "latest_success.json").unlink()
    result = service.get_evidence(page=1, page_size=50)
    assert all(not row["CVEIDs"] for row in result["items"])
    assert not result["cve_analysis"]["is_fresh"]
    assert all(row["EvidenceClassification"] == "INSUFFICIENT_EVIDENCE" for row in result["items"])


def test_non_cve_analysis_rows_are_not_presented_as_related_cves(tmp_path: Path):
    service, _, _, cve_root, _, cve_id = _fixtures(tmp_path)
    run_output = cve_root / "runs" / cve_id / "output"
    for filename in ("results.csv", "candidate_review.csv", "cve_evidence_results.csv"):
        path = run_output / filename
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
        for row in rows:
            if row.get("DriverName") == "NoMatchDrv":
                row["CVE_ID"] = ""
        _write_csv(path, rows, list(rows[0].keys()))

    detail = service.get_driver_evidence(HASHES[5])
    row = detail["items"][0]

    assert row["CVEIDs"] == ""
    assert row["RelatedCVERecords"] == []
    assert len(row["RelatedAnalysisRecords"]) == 1


def test_risk_uses_existing_engine_and_keeps_review_separate_from_confirmation(tmp_path: Path):
    service, _, _, _, blocklist_id, cve_id = _fixtures(tmp_path)

    result = service.assess()
    assert result["summary"]["total_drivers_assessed"] == 9
    assert result["summary"]["confirmed_vulnerable_drivers"] == 0
    assert result["summary"]["drivers_requiring_human_review"] == 9
    assert result["latest_analysis"]["blocklist_run_id"] == blocklist_id
    assert result["latest_analysis"]["cve_run_id"] == cve_id
    assert all(row["ConfirmedVulnerable"] == "NO" for row in result["items"])
    assert all(row["HumanReviewRequired"] == "YES" for row in result["items"])
    assert any(row["RiskCategory"] == "CRITICAL_INVESTIGATION_PRIORITY" for row in result["items"])
    assert any(row["RiskCategory"] == "MEDIUM_INVESTIGATION_PRIORITY" for row in result["items"])
    assert len([row for row in result["items"] if row["Name"] == "DirectDrv"]) == 2


def test_risk_run_becomes_stale_after_inventory_or_analysis_changes(tmp_path: Path):
    service, inventory, _, _, _, _ = _fixtures(tmp_path)
    service.assess()
    inventory.scan_id = "inventory-scan-new"

    stale = service.get_risk()

    assert stale["analysis_status"] == "stale"
    assert stale["is_fresh"] is False
    assert stale["latest_analysis"]["inventory_scan_id"] == SCAN_ID


def test_failed_risk_attempt_preserves_last_successful_run_and_exports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    service, _, _, _, _, _ = _fixtures(tmp_path)
    successful = service.assess()
    successful_run_id = successful["latest_analysis"]["run_id"]

    monkeypatch.setattr(evidence_risk_module._risk_engine, "assess_driver_rows", lambda *args, **kwargs: (_ for _ in ()).throw(ValueError("engine failed")))
    with pytest.raises(RiskAssessmentUnavailable, match="engine failed"):
        service.assess()

    current = service.get_risk()
    assert current["analysis_status"] == "failed"
    assert current["latest_analysis"]["run_id"] == successful_run_id
    assert current["latest_attempt"]["status"] == "failed"
    risk_csv, risk_name = service.export_risk()
    evidence_csv, evidence_name = service.export_evidence()
    assert risk_name.endswith(f"{successful_run_id}.csv")
    assert evidence_name.startswith("driver-evidence-")
    assert len(list(csv.DictReader(risk_csv.splitlines()))) == 9
    assert len(list(csv.DictReader(evidence_csv.splitlines()))) == 9

def test_evidence_and_risk_api_routes_serve_device_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    service, _, _, _, _, _ = _fixtures(tmp_path)
    monkeypatch.setattr(evidence_route, "device_evidence_risk_service", service)
    monkeypatch.setattr(risk_route, "device_evidence_risk_service", service)
    client = TestClient(app)

    evidence = client.get("/api/evidence", params={"page_size": 50})
    summary = client.get("/api/evidence/summary")
    detail = client.get(f"/api/evidence/driver/{HASHES[0]}")
    assert evidence.status_code == summary.status_code == detail.status_code == 200
    assert evidence.json()["total"] == 9
    assert summary.json()["summary"]["total_drivers"] == 9
    assert detail.json()["total"] == 2

    assessed = client.post("/api/risk/assess")
    risk = client.get("/api/risk/summary")
    assert assessed.status_code == risk.status_code == 200
    assert assessed.json()["summary"]["total_drivers_assessed"] == 9
    assert risk.json()["summary"]["confirmed_vulnerable_drivers"] == 0


def _project_csv_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    evidence_rows: List[Dict[str, str]],
    risk_rows: List[Dict[str, str]],
    blocklist_rows: List[Dict[str, str]] | None = None,
    missing: str | None = None,
):
    sources = {}
    rows_by_key = {
        "driver_level": evidence_rows,
        "risk": risk_rows,
        "blocklist": blocklist_rows or [],
    }
    columns_by_key = {
        "driver_level": ["DriverName", "DriverSHA256", "CVE_ID", "DriverLevelAssessment", "ValidationStatus", "DriverLevelEvidenceNote", "CompanyName", "ProductName", "OriginalFilename", "FileVersion", "HumanReviewRequired"],
        "risk": ["Name", "SHA256", "RiskCategory", "HumanReviewRequired", "ConfirmedVulnerable", "RiskPriorityScore", "CompanyName"],
        "blocklist": ["Name", "SHA256", "AnalysisStatus", "MatchedRuleID", "MatchedFriendlyName"],
    }
    for key, columns in columns_by_key.items():
        path = tmp_path / f"{key}.csv"
        if missing == key:
            if path.exists():
                path.unlink()
            sources[key] = path
            continue
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=columns)
            writer.writeheader()
            writer.writerows(rows_by_key[key])
        sources[key] = path
    monkeypatch.setattr(data_loader, "DATA_SOURCES", sources)
    monkeypatch.setattr(data_loader, "SOURCE_META", {key: (key, "csv") for key in sources})
    project_store = data_loader.DataStore()
    monkeypatch.setattr(evidence_route, "store", project_store)
    monkeypatch.setattr(risk_route, "store", project_store)
    monkeypatch.setattr(analytics, "store", project_store)
    monkeypatch.setattr(analytics, "get_evidence_mismatches", lambda: [])
    return project_store


def test_project_csv_evidence_endpoint_maps_sha_cve_status_and_filters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    digest = "a" * 64
    evidence_rows = [
        {
            "DriverName": "AppleSSD", "DriverSHA256": digest, "CVE_ID": f"CVE-2024-000{index}",
            "DriverLevelAssessment": "SAME_COMPONENT_DRIVER_LEVEL", "ValidationStatus": "VALIDATED",
            "DriverLevelEvidenceNote": "Component-specific evidence", "CompanyName": "Apple",
            "ProductName": "Storage", "OriginalFilename": "AppleSSD.sys", "FileVersion": "1.0",
            "HumanReviewRequired": "YES",
        }
        for index in (1, 2)
    ]
    _project_csv_store(
        tmp_path,
        monkeypatch,
        evidence_rows,
        [],
        [{"Name": "AppleSSD", "SHA256": digest, "AnalysisStatus": "NO_MATCH_FOUND", "MatchedRuleID": "", "MatchedFriendlyName": ""}],
    )
    client = TestClient(app)

    response = client.get("/api/evidence", params={"source": "project_csv", "page_size": 10})
    filtered = client.get("/api/evidence", params={
        "source": "project_csv", "classification": "SAME_COMPONENT_DRIVER_LEVEL",
        "validation": "VALIDATED", "q": digest, "page_size": 10,
    })

    assert response.status_code == filtered.status_code == 200
    body = response.json()
    assert body["total"] == body["source_record_count"] == 2
    assert body["source_scope"] == "project_csv"
    assert body["summary"]["driver_level_evidence"] == 2
    assert body["items"][0]["Name"] == "AppleSSD"
    assert body["items"][0]["SHA256"] == digest
    assert body["items"][0]["CVEIDs"] in {"CVE-2024-0001", "CVE-2024-0002"}
    assert body["items"][0]["ValidationStatus"] == "VALIDATED"
    assert filtered.json()["total"] == 2


def test_project_csv_evidence_discloses_invalid_hash_and_empty_or_missing_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    invalid_row = {
        "DriverName": "DriverWithoutValidHash", "DriverSHA256": "bad-hash", "CVE_ID": "CVE-2024-0001",
        "DriverLevelAssessment": "SAME_COMPONENT_DRIVER_LEVEL", "ValidationStatus": "VALIDATED",
    }
    _project_csv_store(tmp_path, monkeypatch, [invalid_row], [], [])
    client = TestClient(app)
    invalid = client.get("/api/evidence", params={"source": "project_csv"})
    assert invalid.status_code == 200
    assert invalid.json()["summary"]["missing_or_invalid_sha256"] == 1
    assert "MISSING_OR_INVALID_SHA256" in invalid.json()["items"][0]["EvidenceClassifications"]
    assert invalid.json()["items"][0]["BlocklistMatch"] == "UNKNOWN"

    _project_csv_store(tmp_path, monkeypatch, [], [], [])
    empty = client.get("/api/evidence", params={"source": "project_csv"})
    assert empty.status_code == 200
    assert empty.json()["analysis_status"] == "empty"
    assert empty.json()["total"] == 0

    _project_csv_store(tmp_path, monkeypatch, [], [], [], missing="driver_level")
    missing = client.get("/api/evidence", params={"source": "project_csv"})
    assert missing.status_code == 503


def test_project_csv_risk_endpoint_preserves_categories_and_investigation_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    linked_hash = "1" * 64
    risk_rows = [
        {"Name": "MediumDriver", "SHA256": linked_hash, "RiskCategory": "MEDIUM_INVESTIGATION_PRIORITY", "HumanReviewRequired": "YES", "ConfirmedVulnerable": "NO", "RiskPriorityScore": "5", "CompanyName": "Contoso"},
        {"Name": "IncompleteDriver", "SHA256": "2" * 64, "RiskCategory": "INCOMPLETE_EVIDENCE", "HumanReviewRequired": "YES", "ConfirmedVulnerable": "NO", "RiskPriorityScore": "0", "CompanyName": "Contoso"},
        {"Name": "NoSignalDriver", "SHA256": "3" * 64, "RiskCategory": "NO_DIRECT_RISK_SIGNAL_FOUND", "HumanReviewRequired": "NO", "ConfirmedVulnerable": "NO", "RiskPriorityScore": "0", "CompanyName": "Contoso"},
    ]
    evidence_rows = [
        {"DriverName": "MediumDriver", "DriverSHA256": linked_hash, "CVE_ID": "CVE-2025-0001", "DriverLevelAssessment": "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW", "ValidationStatus": "REQUIRES_REVIEW"},
        {"DriverName": "OtherDriver", "DriverSHA256": "4" * 64, "CVE_ID": "CVE-2025-0002", "DriverLevelAssessment": "SAME_COMPONENT_DRIVER_LEVEL", "ValidationStatus": "VALIDATED"},
    ]
    _project_csv_store(tmp_path, monkeypatch, evidence_rows, risk_rows)
    client = TestClient(app)

    response = client.get("/api/risk", params={"source": "project_csv", "page_size": 10})
    filtered = client.get("/api/risk", params={"source": "project_csv", "category": "MEDIUM_INVESTIGATION_PRIORITY"})

    assert response.status_code == filtered.status_code == 200
    body = response.json()
    assert body["total"] == body["source_record_count"] == 3
    assert body["summary"]["drivers_requiring_investigation"] == 2
    assert body["summary"]["medium_priority"] == 1
    assert body["summary"]["incomplete_evidence"] == 1
    assert body["summary"]["no_direct_risk_signal"] == 1
    assert body["summary"]["confirmed_vulnerable_drivers"] == 0
    assert body["items"][0]["SHA256"] == linked_hash
    assert body["items"][0]["DriverEvidenceMatchBasis"] == "SHA256"
    assert [row["CVE_ID"] for row in body["items"][0]["LinkedDriverEvidenceRecords"]] == ["CVE-2025-0001"]
    assert body["items"][0]["LinkedDriverEvidenceRecords"][0]["EvidenceSourceFile"] == "driver_level.csv"
    assert filtered.json()["total"] == 1


def test_project_csv_risk_endpoint_distinguishes_empty_and_missing_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _project_csv_store(tmp_path, monkeypatch, [], [], [])
    client = TestClient(app)
    empty = client.get("/api/risk", params={"source": "project_csv"})
    assert empty.status_code == 200
    assert empty.json()["analysis_status"] == "empty"
    assert empty.json()["total"] == 0

    _project_csv_store(tmp_path, monkeypatch, [], [], [], missing="risk")
    missing = client.get("/api/risk", params={"source": "project_csv"})
    assert missing.status_code == 503


def test_dashboard_csv_refresh_endpoint_only_reloads_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    calls = []

    class DashboardData:
        def refresh(self):
            calls.append("refresh")
            return {"dashboard_run": None, "latest_run": None, "source": "canonical", "message": None}

    class SourceStore:
        last_refreshed = "2026-03-01T00:00:00Z"

        @staticmethod
        def status_list():
            return []

    monkeypatch.setattr(data_status_route, "dashboard_data_service", DashboardData())
    monkeypatch.setattr(data_status_route, "store", SourceStore())
    response = TestClient(app).post("/api/refresh")

    assert response.status_code == 200
    assert response.json()["refreshed"] is True
    assert calls == ["refresh"]


def _make_blocklist_stale(blocklist_root: Path) -> None:
    manifest_path = blocklist_root / "runs" / "blocklist-current" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["inventory_scan_id"] = "older-inventory-scan"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def test_stale_blocklist_risk_is_unavailable_not_record_not_found(tmp_path: Path):
    service, _, blocklist_root, _, _, _ = _fixtures(tmp_path)
    _make_blocklist_stale(blocklist_root)

    result = service.assess()

    assert result["total"] == 9
    assessments = {row["BlocklistAssessment"] for row in result["items"]}
    assert assessments == {"BLOCKLIST_ANALYSIS_UNAVAILABLE"}
    assert all("BLOCKLIST_RECORD_NOT_FOUND" not in row["BlocklistAssessment"] for row in result["items"])
    assert all(row["BlocklistMatch"] == "UNKNOWN" for row in result["items"])
    assert all(row["BlocklistRunID"] == "" for row in result["items"])
    assert any(
        row["Name"] == "NoMatchDrv" and row["RiskCategory"] == "INCOMPLETE_EVIDENCE"
        for row in result["items"]
    )


def test_missing_blocklist_source_risk_is_unavailable(tmp_path: Path):
    service, _, blocklist_root, _, _, _ = _fixtures(tmp_path)
    (blocklist_root / "latest_success.json").unlink()

    result = service.assess()

    assert all(row["BlocklistAssessment"] == "BLOCKLIST_ANALYSIS_UNAVAILABLE" for row in result["items"])
    assert all(row["BlocklistMatch"] == "UNKNOWN" for row in result["items"])
    assert all(row["BlocklistRunID"] == "" for row in result["items"])


def test_current_blocklist_risk_preserves_negative_match(tmp_path: Path):
    service, _, _, _, _, _ = _fixtures(tmp_path)

    result = service.assess()

    no_match = next(row for row in result["items"] if row["Name"] == "NoMatchDrv")
    blocklisted = next(row for row in result["items"] if row["Name"] == "BlocklistDrv")
    assert no_match["BlocklistAssessment"] == "NO_SHA256_DENY_MATCH_FOUND"
    assert no_match["BlocklistMatch"] == "NO"
    assert no_match["RiskCategory"] == "NO_DIRECT_RISK_SIGNAL_FOUND"
    assert blocklisted["BlocklistAssessment"] == "POTENTIAL_MICROSOFT_BLOCKLIST_HASH_MATCH"
    assert blocklisted["BlocklistMatch"] == "YES"
    assert blocklisted["RiskCategory"] == "CRITICAL_INVESTIGATION_PRIORITY"
