from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import PROJECT_ROOT
from app.main import app
from app.routes import blocklist as blocklist_route
from app.services.device_blocklist_analysis import (
    BlocklistAnalysisFailed,
    BlocklistNoInventory,
    DeviceBlocklistAnalysisService,
)


MATCH_SHA256 = "a" * 64
NO_MATCH_SHA256 = "b" * 64
DEVICE_A = {
    "device_id": "a" * 32,
    "hostname": "DEVICE-A",
    "windows_version": "Windows 11 Pro",
    "windows_version_number": "10.0.26100",
    "windows_build": "26100",
    "architecture": "64-bit",
}
DEVICE_B = {**DEVICE_A, "device_id": "b" * 32, "hostname": "DEVICE-B"}


def _driver(name: str, sha256: str, path_name: str | None = None) -> Dict[str, str]:
    path = path_name or f"C:\\Windows\\System32\\drivers\\{name}.sys"
    return {
        "Name": name,
        "DisplayName": f"{name} display",
        "State": "Running",
        "StartMode": "Auto",
        "PathName": path,
        "ResolvedPath": path,
        "PathExists": "Yes",
        "SHA256": sha256,
        "FileVersion": "1.2.3.4",
        "ProductVersion": "1.2.3.4",
        "CompanyName": "Research Test",
        "ProductName": "Test Product",
        "OriginalFilename": f"{name}.sys",
        "SignatureStatus": "Valid",
        "SignerSubject": "CN=Research Test",
    }


class FakeInventoryService:
    def __init__(
        self,
        project_root: Path,
        device: Dict[str, str],
        drivers: List[Dict[str, str]],
        scan_id: str | None = "inventory-scan-a",
    ) -> None:
        self.project_root = project_root
        self.device = dict(device)
        self.drivers = [dict(driver) for driver in drivers]
        self.scan_id = scan_id

    def get_inventory(self) -> Dict[str, Any]:
        scan = None
        if self.scan_id:
            scan = {
                "run_id": self.scan_id,
                "status": "success",
                "started_at": "2025-01-01T10:00:00+00:00",
                "completed_at": "2025-01-01T10:01:00+00:00",
            }
        return {
            "data_source": "Mocked current device inventory",
            "scan_status": "success" if scan else "not_scanned",
            "device": dict(self.device),
            "latest_scan": scan,
            "latest_attempt": scan,
            "last_successful_scan_at": (scan or {}).get("completed_at"),
            "summary": {"total": len(self.drivers)},
            "drivers": [dict(driver) for driver in self.drivers],
            "error": None,
        }


def _policy_xml(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"""<Policy xmlns="urn:test-policy">
  <Deny ID="rule-match-a" FriendlyName="Test deny rule A" Hash="{MATCH_SHA256}" />
  <Deny ID="rule-match-b" FriendlyName="Test deny rule B" Hash="{MATCH_SHA256}" />
  <Deny ID="sha1-rule" FriendlyName="Ignored SHA1" Hash="{'c' * 40}" />
</Policy>""",
        encoding="utf-8",
    )
    return path


def _service(
    tmp_path: Path,
    device: Dict[str, str] = DEVICE_A,
    drivers: List[Dict[str, str]] | None = None,
    scan_id: str | None = "inventory-scan-a",
    policy_path: Path | None = None,
) -> tuple[DeviceBlocklistAnalysisService, FakeInventoryService, Path]:
    inventory = FakeInventoryService(
        tmp_path,
        device,
        drivers if drivers is not None else [_driver("MatchedDrv", MATCH_SHA256)],
        scan_id,
    )
    xml_path = policy_path or _policy_xml(tmp_path / "policy" / "DriverPolicy_Enforced.xml")
    service = DeviceBlocklistAnalysisService(
        inventory_service=inventory,
        project_root=tmp_path,
        analyzer_script=PROJECT_ROOT / "vulnerability-analysis" / "microsoft-blocklist" / "blocklist_analyzer.py",
        policy_xml=xml_path,
    )
    return service, inventory, xml_path


def test_current_inventory_is_analyzed_with_hash_statuses_and_xml_rule_details(tmp_path: Path):
    rows = [
        _driver("MatchedDrv", MATCH_SHA256),
        _driver("UnmatchedDrv", NO_MATCH_SHA256),
        _driver("MissingHashDrv", ""),
        _driver("InvalidHashDrv", "not-a-sha256"),
    ]
    service, _, _ = _service(tmp_path, drivers=rows)

    response = service.analyze()

    assert response["device"]["hostname"] == "DEVICE-A"
    assert response["inventory_scan"]["run_id"] == "inventory-scan-a"
    assert response["latest_analysis"]["completed_at"]
    assert response["summary"] == {
        "total_analyzed": 4,
        "matches": 1,
        "no_matches": 1,
        "missing_or_invalid_sha256": 2,
        "analysis_errors": 0,
        "potential_matches": 1,
        "no_match": 1,
    }
    results = {row["Name"]: row for row in response["items"]}
    assert results["MatchedDrv"]["AnalysisStatus"] == "MATCH_FOUND"
    assert results["MatchedDrv"]["MatchFound"] == "true"
    assert results["MatchedDrv"]["MatchedRuleID"] == "rule-match-a; rule-match-b"
    assert results["MatchedDrv"]["MatchedFriendlyName"] == "Test deny rule A; Test deny rule B"
    assert results["MatchedDrv"]["CompanyName"] == "Research Test"
    assert results["MatchedDrv"]["FileVersion"] == "1.2.3.4"
    assert results["MatchedDrv"]["SignatureStatus"] == "Valid"
    assert results["MatchedDrv"]["DriverPath"].endswith("MatchedDrv.sys")
    assert results["UnmatchedDrv"]["AnalysisStatus"] == "NO_MATCH_FOUND"
    assert results["UnmatchedDrv"]["MatchFound"] == "false"
    assert results["MissingHashDrv"]["AnalysisStatus"] == "MISSING_OR_INVALID_SHA256"
    assert results["MissingHashDrv"]["MatchFound"] == "unknown"
    assert results["InvalidHashDrv"]["AnalysisStatus"] == "MISSING_OR_INVALID_SHA256"


def test_device_results_are_isolated_and_history_is_retained(tmp_path: Path):
    service_a, _, _ = _service(tmp_path, drivers=[_driver("DeviceADriver", MATCH_SHA256)])
    service_b, _, _ = _service(
        tmp_path,
        device=DEVICE_B,
        drivers=[_driver("DeviceBDriver", NO_MATCH_SHA256)],
    )

    service_a.analyze()
    before_b = service_b.get_current()
    service_b.analyze()
    after_a = service_a.get_current()
    runs_a = service_a.list_runs()
    runs_b = service_b.list_runs()

    assert before_b["analysis_status"] == "not_analyzed"
    assert [row["Name"] for row in after_a["items"]] == ["DeviceADriver"]
    assert after_a["items"][0]["AnalysisStatus"] == "MATCH_FOUND"
    assert len(runs_a["items"]) == 1
    assert len(runs_b["items"]) == 1
    assert runs_a["items"][0]["device"]["device_id"] != runs_b["items"][0]["device"]["device_id"]


def test_failed_analysis_preserves_last_successful_run_and_records_error_attempt(tmp_path: Path):
    service, _, xml_path = _service(tmp_path, drivers=[_driver("GoodDrv", MATCH_SHA256)])
    successful = service.analyze()
    successful_run_id = successful["latest_analysis"]["run_id"]
    xml_path.unlink()

    with pytest.raises(BlocklistAnalysisFailed, match="failed"):
        service.analyze()

    current = service.get_current()
    history = service.list_runs()
    failed_run = next(run for run in history["items"] if run["status"] == "failed")
    failed_detail = service.get_run(failed_run["run_id"])

    assert current["latest_analysis"]["run_id"] == successful_run_id
    assert current["latest_attempt"]["status"] == "failed"
    assert current["analysis_status"] == "failed"
    assert current["items"][0]["AnalysisStatus"] == "MATCH_FOUND"
    assert len(history["items"]) == 2
    assert failed_detail["items"][0]["AnalysisStatus"] == "ANALYSIS_ERROR"


def test_new_inventory_scan_marks_previous_analysis_stale(tmp_path: Path):
    service, inventory, _ = _service(tmp_path, drivers=[_driver("OldDrv", NO_MATCH_SHA256)])
    first = service.analyze()
    inventory.scan_id = "inventory-scan-b"
    inventory.drivers = [_driver("NewDrv", MATCH_SHA256)]

    stale = service.get_current()
    assert stale["analysis_status"] == "stale"
    assert stale["is_fresh"] is False
    assert stale["latest_analysis"]["inventory_scan_id"] == "inventory-scan-a"
    assert stale["results_inventory_scan_id"] == "inventory-scan-a"
    assert stale["items"][0]["Name"] == "OldDrv"

    refreshed = service.analyze()
    assert refreshed["is_fresh"] is True
    assert refreshed["latest_analysis"]["inventory_scan_id"] == "inventory-scan-b"
    assert refreshed["items"][0]["Name"] == "NewDrv"
    assert len(service.list_runs()["items"]) == 2
    assert first["latest_analysis"]["run_id"] != refreshed["latest_analysis"]["run_id"]


def test_no_inventory_is_recorded_and_reported_without_canonical_fallback(tmp_path: Path):
    service, _, _ = _service(tmp_path, drivers=[], scan_id=None)

    with pytest.raises(BlocklistNoInventory, match="Run Driver Inventory first"):
        service.analyze()

    response = service.get_current()
    assert response["analysis_status"] == "no_inventory"
    assert response["items"] == []
    assert response["latest_attempt"]["status"] == "failed"
    assert len(service.list_runs()["items"]) == 1


def test_missing_current_inventory_does_not_present_old_results_as_live(tmp_path: Path):
    service, inventory, _ = _service(tmp_path, drivers=[_driver("OldDrv", MATCH_SHA256)])
    successful = service.analyze()
    inventory.scan_id = None

    response = service.get_current()

    assert response["analysis_status"] == "no_inventory"
    assert response["is_fresh"] is False
    assert response["items"] == []
    assert response["summary"]["total_analyzed"] == 0
    assert response["latest_analysis"]["run_id"] == successful["latest_analysis"]["run_id"]


def test_blocklist_api_supports_analysis_summary_history_and_current_export(tmp_path: Path, monkeypatch):
    service, _, _ = _service(
        tmp_path,
        drivers=[_driver("ApiDrv", MATCH_SHA256)],
    )
    monkeypatch.setattr(blocklist_route, "device_blocklist_analysis_service", service)
    client = TestClient(app)

    before = client.get("/api/blocklist")
    analyzed = client.post("/api/blocklist/analyze")
    summary = client.get("/api/blocklist/summary")
    runs = client.get("/api/blocklist/runs")
    detail = client.get(f"/api/blocklist/runs/{analyzed.json()['latest_analysis']['run_id']}")
    exported = client.get("/api/blocklist/export")

    assert before.status_code == 200
    assert before.json()["analysis_status"] == "not_analyzed"
    assert analyzed.status_code == 200
    assert summary.json()["summary"]["matches"] == 1
    assert runs.json()["total"] == 1
    assert detail.json()["items"][0]["Name"] == "ApiDrv"
    assert exported.status_code == 200
    assert "MATCH_FOUND" in exported.text


def test_empty_inventory_analysis_completes_with_zero_dynamic_counts(tmp_path: Path):
    service, _, _ = _service(tmp_path, drivers=[])

    response = service.analyze()

    assert response["analysis_status"] == "success"
    assert response["summary"]["total_analyzed"] == 0
    assert response["items"] == []


def test_stale_current_export_is_refused_and_status_is_preserved(tmp_path: Path, monkeypatch):
    service, inventory, _ = _service(tmp_path, drivers=[_driver("OldDrv", MATCH_SHA256)])
    service.analyze()
    inventory.scan_id = "inventory-scan-b"
    inventory.drivers = [_driver("NewDrv", NO_MATCH_SHA256)]
    monkeypatch.setattr(blocklist_route, "device_blocklist_analysis_service", service)
    client = TestClient(app)

    with pytest.raises(BlocklistNoInventory, match="current inventory scan"):
        service.export_current()

    current = client.get("/api/blocklist")
    summary = client.get("/api/blocklist/summary")
    exported = client.get("/api/blocklist/export")

    assert current.status_code == 200
    assert current.json()["analysis_status"] == "stale"
    assert current.json()["is_fresh"] is False
    assert summary.json()["analysis_status"] == "stale"
    assert summary.json()["is_fresh"] is False
    assert exported.status_code == 409
    assert "current inventory scan" in exported.json()["detail"]


def test_unanalyzed_current_export_is_refused(tmp_path: Path, monkeypatch):
    service, _, _ = _service(tmp_path, drivers=[_driver("FreshDrv", MATCH_SHA256)])
    monkeypatch.setattr(blocklist_route, "device_blocklist_analysis_service", service)
    client = TestClient(app)

    with pytest.raises(BlocklistNoInventory):
        service.export_current()

    exported = client.get("/api/blocklist/export")
    assert exported.status_code == 409
