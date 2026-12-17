from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pandas as pd
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services import analytics, data_loader
from app.services.dashboard_data_service import DashboardDataService
from monitoring.config import MonitorConfig
from monitoring.stage_runner import (
    APPLICABILITY_CSV,
    APPLICABILITY_SUMMARY_CSV,
    BLOCKLIST_CSV,
    CANDIDATE_REVIEW_CSV,
    CVE_EVIDENCE_CSV,
    DRIVER_LEVEL_CSV,
    DRIVERS_CSV,
    DRIVERS_ENRICHED_CSV,
    DUPLICATE_CVE_CSV,
    EXCLUDED_NOISE_CSV,
    NVD_CSV,
    RISK_ASSESSMENT_CSV,
    VALIDATED_CVE_CSV,
)


DISCOVERY_HEADER = (
    "Name,DisplayName,State,StartMode,Started,Status,ServiceType,PathName,"
    "ResolvedPath,PathExists"
)
ENRICHED_HEADER = (
    f"{DISCOVERY_HEADER},SHA256,FileVersion,ProductVersion,CompanyName,ProductName,"
    "OriginalFilename,SignatureStatus,SignerSubject,Thumbprint"
)
BLOCKLIST_HEADER = (
    "Name,DisplayName,ResolvedPath,FileVersion,CompanyName,SignatureStatus,SHA256,"
    "AnalysisStatus,MatchedRuleID,MatchedFriendlyName"
)
NVD_HEADER = (
    "DriverName,DisplayName,CompanyName,ProductName,OriginalFilename,FileVersion,"
    "DriverSHA256,AnalysisStatus,SearchTerm,CVE_ID,Published,LastModified,"
    "VulnerabilityStatus,Description,CVSSVersion,CVSSScore,Severity,CVSSVector,"
    "CPECriteria,AffectedVersionDetails,NVD_URL"
)
DRIVER_LEVEL_HEADER = (
    "DriverName,DriverSHA256,CVE_ID,Severity,CVSSScore,DriverLevelAssessment,"
    "DriverLevelEvidenceNote,CVEReferencedDriverFiles"
)
RISK_HEADER = (
    "Name,SHA256,CompanyName,SignatureAssessment,RiskPriorityScore,RiskCategory,"
    "CVEIDs,DriverLevelCVEAssessment"
)

STAGE_NAMES = (
    "driver_discovery",
    "metadata_collection",
    "microsoft_blocklist",
    "nvd_analysis",
    "cve_validation",
    "applicability_analysis",
    "candidate_review",
    "cve_evidence_verification",
    "driver_level_verification",
    "risk_assessment",
)


def _write_csv(path: Path, header: str, rows: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = header
    if rows:
        content += "\n" + "\n".join(rows)
    path.write_text(content + "\n", encoding="utf-8")


def _canonical_sources(tmp_path: Path, monkeypatch) -> None:
    for key in data_loader.DATA_SOURCES:
        canonical = tmp_path / "canonical" / f"{key}.csv"
        _write_csv(canonical, "Name,SHA256", ["CanonicalDrv,canonical-hash"])
        monkeypatch.setitem(data_loader.DATA_SOURCES, key, canonical)


def test_cve_metrics_separate_evidence_potential_matches_and_confirmations():
    nvd = pd.DataFrame([
        {"CVE_ID": "CVE-2024-0001"},
        {"CVE_ID": "CVE-2024-0001"},
        {"CVE_ID": "CVE-2024-0002"},
    ])
    validated = pd.DataFrame([
        {"DriverName": "a.sys", "CVE_ID": "CVE-2024-0001", "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW"},
        {"DriverName": "a.sys", "CVE_ID": "CVE-2024-0001", "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW"},
        {"DriverName": "b.sys", "CVE_ID": "CVE-2024-0002", "ValidationStatus": "LIKELY_PRODUCT_MISMATCH_REQUIRES_REVIEW"},
    ])
    driver_level = pd.DataFrame([
        {"DriverName": "a.sys", "CVE_ID": "CVE-2024-0001", "ConfirmedVulnerable": "YES"},
        {"DriverName": "a.sys", "CVE_ID": "CVE-2024-0001", "ConfirmedVulnerable": "NO"},
        {"DriverName": "b.sys", "CVE_ID": "CVE-2024-0002", "ConfirmedVulnerable": "NO"},
    ])

    metrics = analytics._cve_reporting_metrics(nvd, validated, driver_level)

    assert metrics == {
        "total_unique_cves": 2,
        "total_cve_records": 3,
        "validated_unique_cves": 2,
        "potential_cve_driver_matches": 1,
        "confirmed_driver_vulnerabilities": 1,
    }


def _make_config(tmp_path: Path) -> MonitorConfig:
    root = tmp_path / "project"
    runs = root / "monitoring" / "runs"
    state = root / "monitoring" / "state"
    state.mkdir(parents=True, exist_ok=True)
    return MonitorConfig(
        project_root=root,
        runs_dir=runs,
        state_dir=state,
        latest_success_file=state / "latest_success.json",
        latest_run_file=state / "latest_run.json",
        lock_file=state / "monitor.lock",
        platform="win32",
    )


def _write_run(
    config: MonitorConfig,
    run_id: str,
    *,
    status: str = "success",
    platform: str = "win32",
    failed_stage: str | None = None,
    missing_output: str | None = None,
    unreadable_output: str | None = None,
    invalid_schema: bool = False,
    driver_name: str = "RunDriver",
) -> dict:
    run_dir = config.runs_dir / run_id
    output = run_dir / "output"
    stages = [
        {"name": name, "status": "failed" if name == failed_stage else "success"}
        for name in STAGE_NAMES
    ]
    manifest = {
        "run_id": run_id,
        "status": status,
        "platform": platform,
        "started_at": "2026-01-01T00:00:00+00:00",
        "ended_at": f"2026-01-01T00:00:{int(run_id[-1]):02d}+00:00",
        "stages": stages,
    }
    (run_dir / "manifest.json").parent.mkdir(parents=True, exist_ok=True)
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    driver_row = (
        f"{driver_name},{driver_name},Running,Auto,True,OK,Kernel Driver,"
        f"C:\\\\Windows\\\\System32\\\\drivers\\\\{driver_name}.sys,"
        f"C:\\\\Windows\\\\System32\\\\drivers\\\\{driver_name}.sys,Yes,"
        f"{'a' * 64},1.0,1.0,Example Corp,Example Product,{driver_name}.sys,"
        "Valid,Example Signer,thumbprint"
    )
    blocklist_row = (
        f"{driver_name},{driver_name},C:\\\\Windows\\\\System32\\\\drivers\\\\{driver_name}.sys,"
        f"1.0,Example Corp,Valid,{'a' * 64},NO_SHA256_MATCH_FOUND,,"
    )
    nvd_row = (
        f"{driver_name},{driver_name},Example Corp,Example Product,{driver_name}.sys,"
        f"1.0,{'a' * 64},MATCHED,driver,CVE-2024-12345,2024-01-01,2024-01-02,"
        "Analyzed,Description,3.1,7.5,HIGH,vector,cpe,version details,https://nvd.nist.gov/"
    )
    driver_level_row = (
        f"{driver_name},{'a' * 64},CVE-2024-12345,HIGH,7.5,"
        "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED,Review required,driver.sys"
    )
    risk_row = (
        f"{driver_name},{'a' * 64},Example Corp,VALID,80,"
        "HIGH_INVESTIGATION_PRIORITY,CVE-2024-12345,REQUIRES_REVIEW"
    )
    _write_csv(output / DRIVERS_CSV, DISCOVERY_HEADER)
    _write_csv(output / DRIVERS_ENRICHED_CSV, ENRICHED_HEADER, [driver_row])
    _write_csv(output / BLOCKLIST_CSV, BLOCKLIST_HEADER, [blocklist_row])
    if invalid_schema:
        _write_csv(output / BLOCKLIST_CSV, "Name,SHA256", [f"{driver_name},{'a' * 64}"])
    _write_csv(output / NVD_CSV, NVD_HEADER, [nvd_row])
    _write_csv(output / VALIDATED_CVE_CSV, NVD_HEADER + ",ValidationStatus", [nvd_row + ",VALID"])
    _write_csv(output / APPLICABILITY_CSV, NVD_HEADER + ",ApplicabilityStatus", [nvd_row + ",REQUIRES_REVIEW"])
    _write_csv(output / APPLICABILITY_SUMMARY_CSV, "ApplicabilityStatus,RecordCount", ["REQUIRES_REVIEW,1"])
    _write_csv(output / DUPLICATE_CVE_CSV, "DriverSHA256,CVE_ID,RecordCount", [])
    review_header = NVD_HEADER + ",CandidateReviewStatus,IdentityEvidence"
    _write_csv(output / CANDIDATE_REVIEW_CSV, review_header, [nvd_row + ",REQUIRES_REVIEW,matched"])
    _write_csv(output / EXCLUDED_NOISE_CSV, review_header)
    _write_csv(output / CVE_EVIDENCE_CSV, NVD_HEADER + ",NVD_API_URL", [nvd_row + ",https://nvd.nist.gov/"])
    _write_csv(output / DRIVER_LEVEL_CSV, DRIVER_LEVEL_HEADER, [driver_level_row])
    _write_csv(output / RISK_ASSESSMENT_CSV, RISK_HEADER, [risk_row])

    if missing_output:
        (output / missing_output).unlink()
    if unreadable_output:
        (output / unreadable_output).write_bytes(b"\xff\xfe\xff")
    return manifest


def _make_service(tmp_path: Path, monkeypatch) -> tuple[DashboardDataService, MonitorConfig]:
    _canonical_sources(tmp_path, monkeypatch)
    config = _make_config(tmp_path)
    data_store = data_loader.DataStore()
    return DashboardDataService(data_store, config), config


def test_selects_latest_complete_run_and_exposes_latest_attempt(tmp_path: Path, monkeypatch):
    service, config = _make_service(tmp_path, monkeypatch)
    _write_run(config, "run_001", driver_name="OlderDrv")
    _write_run(config, "run_002", driver_name="LatestDrv")
    _write_run(config, "run_003", status="failed", failed_stage="risk_assessment")
    config.latest_success_file.write_text("{}", encoding="utf-8")
    config.latest_run_file.write_text(json.dumps({
        "run_id": "run_003",
        "status": "failed",
        "platform": "win32",
        "ended_at": "2026-01-01T00:00:03+00:00",
    }), encoding="utf-8")

    status = service.refresh()
    assert status["dashboard_run"]["run_id"] == "run_002"
    assert status["latest_run"]["run_id"] == "run_003"
    assert status["latest_run"]["status"] == "failed"
    assert service.store.df("drivers_enriched").iloc[0]["Name"] == "LatestDrv"


def test_rejects_failed_incomplete_non_windows_and_invalid_csv_runs(tmp_path: Path, monkeypatch):
    service, config = _make_service(tmp_path, monkeypatch)
    _write_run(config, "run_001", driver_name="AcceptedDrv")
    service.refresh()
    assert service.status()["dashboard_run"]["run_id"] == "run_001"

    invalid_runs = (
        {"run_id": "run_002", "status": "failed"},
        {"run_id": "run_003", "failed_stage": "risk_assessment"},
        {"run_id": "run_004", "platform": "linux"},
        {"run_id": "run_005", "missing_output": RISK_ASSESSMENT_CSV},
        {"run_id": "run_006", "unreadable_output": BLOCKLIST_CSV},
        {"run_id": "run_007", "invalid_schema": True},
    )
    for arguments in invalid_runs:
        _write_run(config, **arguments)
        status = service.refresh()
        assert status["dashboard_run"]["run_id"] == "run_001"
        assert service.store.df("drivers_enriched").iloc[0]["Name"] == "AcceptedDrv"


def test_uses_canonical_sources_when_no_complete_run_exists(tmp_path: Path, monkeypatch):
    service, config = _make_service(tmp_path, monkeypatch)
    _write_run(config, "run_001", status="partial")

    status = service.refresh()
    assert status["dashboard_run"] is None
    assert status["source"] == "canonical"
    assert service.store.df("drivers_enriched").iloc[0]["Name"] == "CanonicalDrv"


def test_api_serves_selected_isolated_snapshot_and_refreshes_after_success(tmp_path: Path, monkeypatch):
    service, config = _make_service(tmp_path, monkeypatch)
    from app import main
    from app.routes import drivers as drivers_route
    from app.routes import data_status as data_status_route

    monkeypatch.setattr(main, "dashboard_data_service", service)
    monkeypatch.setattr(drivers_route.device_driver_inventory_service, "platform_name", "darwin")
    monkeypatch.setattr(analytics, "dashboard_data_service", service)
    monkeypatch.setattr(analytics, "store", service.store)
    monkeypatch.setattr(data_status_route, "dashboard_data_service", service)
    monkeypatch.setattr(data_status_route, "store", service.store)
    _write_run(config, "run_001", driver_name="DashboardDrv")
    config.latest_success_file.write_text(json.dumps({"run_id": "run_001"}), encoding="utf-8")
    config.latest_run_file.write_text(json.dumps({
        "run_id": "run_001",
        "status": "success",
        "platform": "win32",
        "ended_at": "2026-01-01T00:00:01+00:00",
    }), encoding="utf-8")

    client = TestClient(main.app)
    response = client.get("/api/drivers")
    overview = client.get("/api/overview")
    data_status = client.get("/api/data-status")
    snapshot = client.get("/api/dashboard-snapshot")
    refreshed = client.post("/api/refresh")

    assert response.status_code == 200
    assert response.json()["items"] == []
    assert response.json()["scan_status"] == "unsupported"
    assert overview.status_code == 200
    assert overview.json()["dashboard_data_source"] == "monitoring"
    assert overview.json()["monitoring_run"]["run_id"] == "run_001"
    assert overview.json()["monitoring_run"]["platform"] == "win32"
    assert "cve_pipeline" in overview.json()
    assert "metric_availability" in overview.json()
    assert overview.json()["data_sources"][0]["filename"]
    assert data_status.status_code == 200
    assert data_status.json()["monitoring_run"]["run_id"] == "run_001"
    assert snapshot.status_code == 200
    assert snapshot.json()["dashboard_run"]["run_id"] == "run_001"
    assert refreshed.status_code == 200
    assert refreshed.json()["dashboard_data_source"] == "monitoring"


def test_overview_distinguishes_empty_outputs_missing_sources_and_stale_files(tmp_path: Path, monkeypatch):
    service, _ = _make_service(tmp_path, monkeypatch)
    monkeypatch.setattr(analytics, "dashboard_data_service", service)
    monkeypatch.setattr(analytics, "store", service.store)

    candidate_path = data_loader.DATA_SOURCES["non_driver"]
    _write_csv(candidate_path, "Name,SHA256")
    service.store.refresh()
    empty_overview = analytics.overview()
    candidate_stage = next(stage for stage in empty_overview["cve_pipeline"]["stages"] if stage["key"] == "retained_candidates")
    assert candidate_stage["available"] is True
    assert candidate_stage["record_count"] == 0

    nvd_path = data_loader.DATA_SOURCES["nvd"]
    nvd_path.unlink()
    service.store.refresh()
    missing_overview = analytics.overview()
    assert missing_overview["metric_availability"]["nvd_candidate_records"] is False
    nvd_stage = next(stage for stage in missing_overview["cve_pipeline"]["stages"] if stage["key"] == "nvd_candidates")
    assert nvd_stage["available"] is False
    assert nvd_stage["record_count"] is None

    risk_path = data_loader.DATA_SOURCES["risk"]
    old_time = risk_path.stat().st_mtime - 31 * 86400
    import os
    os.utime(risk_path, (old_time, old_time))
    service.store.refresh()
    risk_source = next(source for source in service.store.status_list() if source["key"] == "risk")
    assert risk_source["stale"] is True
