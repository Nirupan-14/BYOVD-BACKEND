from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.main import app
from app.services.comparison_service import ComparisonService
from monitoring.config import MonitorConfig


PIPELINE_STAGES = (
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
DRIVER_HEADER = [
    "Name", "DisplayName", "State", "StartMode", "Started", "Status",
    "ServiceType", "PathName", "ResolvedPath", "PathExists", "SHA256",
    "FileVersion", "ProductVersion", "CompanyName", "ProductName",
    "OriginalFilename", "SignatureStatus", "SignerSubject", "Thumbprint",
]
BLOCKLIST_HEADER = [
    "Name", "DisplayName", "ResolvedPath", "FileVersion", "CompanyName",
    "SignatureStatus", "SHA256", "AnalysisStatus", "MatchedRuleID",
    "MatchedFriendlyName",
]
CVE_HEADER = [
    "DriverName", "DisplayName", "CompanyName", "ProductName", "OriginalFilename",
    "FileVersion", "DriverSHA256", "CVE_ID", "Severity", "CVSSScore",
    "DriverLevelAssessment", "HumanReviewRequired",
]
NVD_HEADER = [
    "DriverName", "DriverSHA256", "CVE_ID", "Severity", "CVSSScore",
    "AnalysisStatus", "Description",
]
VALIDATED_HEADER = NVD_HEADER + ["ValidationStatus"]
APPLICABILITY_HEADER = VALIDATED_HEADER + ["ApplicabilityStatus"]
RISK_HEADER = [
    "Name", "DisplayName", "SHA256", "DriverSHA256", "BlocklistAssessment",
    "BlocklistMatch", "UniqueCVECount", "CVEIDs", "HighestCVSSScore",
    "HighestCVESeverity", "DriverLevelCVEAssessment", "SignatureAssessment",
    "RiskPriorityScore", "RiskCategory", "RiskAssessmentReason",
    "HumanReviewRequired", "ConfirmedVulnerable",
]


def _write_manifest(run_dir: Path, *, run_id: str, status="success", platform="win32", started_at="2026-01-01T00:00:00+00:00"):
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "output").mkdir(exist_ok=True)
    (run_dir / "logs").mkdir(exist_ok=True)
    if platform != "win32" and status == "success":
        status = "partial"
    stage_results = [
        {
            "name": name,
            "status": "skipped" if platform != "win32" and name in {"driver_discovery", "metadata_collection"} else "success",
        }
        for name in PIPELINE_STAGES
    ]
    manifest = {
        "run_id": run_id,
        "status": status,
        "platform": platform,
        "started_at": started_at,
        "ended_at": started_at,
        "stages": stage_results,
        "summary": {
            "total": len(stage_results),
            "success": sum(stage["status"] == "success" for stage in stage_results),
            "skipped": sum(stage["status"] == "skipped" for stage in stage_results),
        },
        "run_dir": str(run_dir),
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def _driver_row(name: str, sha: str, *, company="A", version="1", signer="A", path="C:/driver.sys"):
    return {
        "Name": name,
        "DisplayName": name,
        "State": "Running",
        "StartMode": "System",
        "Started": "True",
        "Status": "OK",
        "ServiceType": "Kernel Driver",
        "PathName": path,
        "ResolvedPath": path,
        "PathExists": "True",
        "SHA256": sha,
        "FileVersion": version,
        "ProductVersion": version,
        "CompanyName": company,
        "ProductName": "Research Fixture",
        "OriginalFilename": name,
        "SignatureStatus": "Valid",
        "SignerSubject": signer,
        "Thumbprint": "fixture-thumbprint",
    }


def _blocklist_row(name: str, sha: str, status: str, rule_id=""):
    return {
        "Name": name,
        "DisplayName": name,
        "ResolvedPath": "C:/driver.sys",
        "FileVersion": "1",
        "CompanyName": "Fixture",
        "SignatureStatus": "Valid",
        "SHA256": sha,
        "AnalysisStatus": status,
        "MatchedRuleID": rule_id,
        "MatchedFriendlyName": "Fixture rule" if rule_id else "",
    }


def _cve_row(name: str, sha: str, cve: str, severity: str, score: str, assessment: str):
    return {
        "DriverName": name,
        "DisplayName": name,
        "CompanyName": "Fixture",
        "ProductName": "Research Fixture",
        "OriginalFilename": name,
        "FileVersion": "1",
        "DriverSHA256": sha,
        "CVE_ID": cve,
        "Severity": severity,
        "CVSSScore": score,
        "DriverLevelAssessment": assessment,
        "HumanReviewRequired": "YES",
    }


def _risk_row(name: str, sha: str, score: str, category: str):
    return {
        "Name": name,
        "DisplayName": name,
        "SHA256": sha,
        "DriverSHA256": sha,
        "BlocklistAssessment": "NO_SHA256_DENY_MATCH_FOUND",
        "BlocklistMatch": "NO",
        "UniqueCVECount": "0",
        "CVEIDs": "",
        "HighestCVSSScore": "",
        "HighestCVESeverity": "",
        "DriverLevelCVEAssessment": "NO_CVE_EVIDENCE",
        "SignatureAssessment": "VALID_SIGNATURE_REPORTED",
        "RiskPriorityScore": score,
        "RiskCategory": category,
        "RiskAssessmentReason": "Temporary fixture evidence.",
        "HumanReviewRequired": "YES",
        "ConfirmedVulnerable": "NO",
    }


def _write_csv(path: Path, header: list[str], rows: list[dict[str, str]]):
    path.parent.mkdir(parents=True, exist_ok=True)
    import csv
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def make_cfg(tmp_path: Path) -> MonitorConfig:
    proj = tmp_path / "proj"
    runs = proj / "monitoring" / "runs"
    state = proj / "monitoring" / "state"
    runs.mkdir(parents=True)
    state.mkdir(parents=True)
    return MonitorConfig(project_root=proj, runs_dir=runs, state_dir=state, latest_success_file=state / "latest_success.json", latest_run_file=state / "latest_run.json", lock_file=state / "monitor.lock", stages=[])


def seed_two_runs(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir / "run_base"
    target = cfg.runs_dir / "run_target"
    _write_manifest(base, run_id="run_base", started_at="2026-01-01T00:00:00+00:00")
    _write_manifest(target, run_id="run_target", started_at="2026-01-02T00:00:00+00:00")

    _write_csv(base / "output/drivers_enriched.csv", DRIVER_HEADER, [
        _driver_row("a.sys", "a" * 64, company="A", version="1", path="C:/a.sys"),
        _driver_row("b.sys", "b" * 64, company="B", version="1", path="C:/b.sys"),
        _driver_row("dup.sys", "d" * 64, company="D", version="1", path="C:/dup.sys"),
        _driver_row("dup.sys", "d" * 64, company="D", version="1", path="C:/dup2.sys"),
    ])
    _write_csv(target / "output/drivers_enriched.csv", DRIVER_HEADER, [
        _driver_row("a.sys", "a" * 64, company="A2", version="2", signer="A2", path="C:/new/a.sys"),
        _driver_row("c.sys", "c" * 64, company="C", version="1", path="C:/c.sys"),
        _driver_row("dup.sys", "d" * 64, company="D", version="1", path="C:/dup.sys"),
        _driver_row("dup.sys", "d" * 64, company="D", version="1", path="C:/dup2.sys"),
    ])

    _write_csv(base / "output/blocklist_results.csv", BLOCKLIST_HEADER, [
        _blocklist_row("a.sys", "a" * 64, "NO_SHA256_MATCH_FOUND"),
        _blocklist_row("b.sys", "b" * 64, "POTENTIAL_DENY_MATCH", "rule-b"),
    ])
    _write_csv(target / "output/blocklist_results.csv", BLOCKLIST_HEADER, [
        _blocklist_row("a.sys", "a" * 64, "POTENTIAL_DENY_MATCH", "rule-a"),
        _blocklist_row("c.sys", "c" * 64, "NO_SHA256_MATCH_FOUND"),
    ])

    _write_csv(base / "output/driver_level_results.csv", CVE_HEADER, [
        _cve_row("a.sys", "a" * 64, "CVE-2020-0001", "HIGH", "8.0", "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW"),
        _cve_row("b.sys", "b" * 64, "CVE-2020-0002", "MEDIUM", "5.0", "DIFFERENT_COMPONENT_CVE_EVIDENCE"),
    ])
    _write_csv(target / "output/driver_level_results.csv", CVE_HEADER, [
        _cve_row("a.sys", "a" * 64, "CVE-2020-0001", "CRITICAL", "9.0", "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW"),
        _cve_row("a.sys", "a" * 64, "CVE-2024-9999", "HIGH", "7.5", "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW"),
    ])
    nvd_rows = [
        {
            "DriverName": row["DriverName"],
            "DriverSHA256": row["DriverSHA256"],
            "CVE_ID": row["CVE_ID"],
            "Severity": row["Severity"],
            "CVSSScore": row["CVSSScore"],
            "AnalysisStatus": "MATCHED",
            "Description": f"Evidence for {row['CVE_ID']}",
        }
        for row in [
            _cve_row("a.sys", "a" * 64, "CVE-2020-0001", "HIGH", "8.0", "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW"),
            _cve_row("b.sys", "b" * 64, "CVE-2020-0002", "MEDIUM", "5.0", "DIFFERENT_COMPONENT_CVE_EVIDENCE"),
        ]
    ]
    target_nvd_rows = [
        {
            "DriverName": row["DriverName"],
            "DriverSHA256": row["DriverSHA256"],
            "CVE_ID": row["CVE_ID"],
            "Severity": row["Severity"],
            "CVSSScore": row["CVSSScore"],
            "AnalysisStatus": "MATCHED",
            "Description": f"Evidence for {row['CVE_ID']}",
        }
        for row in [
            _cve_row("a.sys", "a" * 64, "CVE-2020-0001", "CRITICAL", "9.0", "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW"),
            _cve_row("a.sys", "a" * 64, "CVE-2024-9999", "HIGH", "7.5", "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW"),
        ]
    ]
    for run_dir, evidence_rows, validation_status, applicability_status in (
        (base, nvd_rows, "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW", "REQUIRES_REVIEW"),
        (target, target_nvd_rows, "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW", "REQUIRES_REVIEW"),
    ):
        validated_rows = [{**row, "ValidationStatus": validation_status} for row in evidence_rows]
        applicability_rows = [{**row, "ApplicabilityStatus": applicability_status} for row in validated_rows]
        _write_csv(run_dir / "output/nvd_results.csv", NVD_HEADER, evidence_rows)
        _write_csv(run_dir / "output/validated_cve_results.csv", VALIDATED_HEADER, validated_rows)
        _write_csv(run_dir / "output/applicability_results.csv", APPLICABILITY_HEADER, applicability_rows)

    _write_csv(base / "output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "10", "NO_DIRECT_RISK_SIGNAL_FOUND"),
        _risk_row("b.sys", "b" * 64, "40", "INCOMPLETE_EVIDENCE"),
    ])
    _write_csv(target / "output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "100", "CRITICAL_INVESTIGATION_PRIORITY"),
        _risk_row("c.sys", "c" * 64, "30", "LOWER_PRIORITY_MANUAL_REVIEW"),
    ])
    return cfg


def test_compare_detects_new_removed_modified_and_duplicates(tmp_path: Path):
    cfg = seed_two_runs(tmp_path)
    svc = ComparisonService(config=cfg)
    res = svc.compare_runs("run_base", "run_target")
    assert res["found"] is True
    assert res["status"] == "ok"
    d = res["domains"]["drivers"]
    assert d["counts"]["added"] == 1
    assert d["counts"]["removed"] == 1
    assert d["counts"]["modified"] == 1
    driver_changes = d["modified"][0]["changes"]
    assert {"FileVersion", "CompanyName", "SignerSubject", "ResolvedPath"} <= set(driver_changes)
    assert d["duplicate_counts"]["base"]["duplicates"] == 1
    b = res["domains"]["blocklist"]
    assert b["counts"]["added"] == 1
    assert b["counts"]["removed"] == 1
    assert b["counts"]["modified"] == 1
    assert b["modified"][0]["changes"]["AnalysisStatus"]["to"] == "POTENTIAL_DENY_MATCH"
    c = res["domains"]["cves"]
    assert c["counts"]["added"] == 1
    assert c["counts"]["removed"] == 1
    assert c["counts"]["modified"] == 1
    assert c["modified"][0]["changes"]["severity"]["to"] == "CRITICAL"
    assert res["domains"]["nvd_evidence"]["counts"]["added"] == 1
    assert res["domains"]["validated_cves"]["counts"]["removed"] == 1
    assert res["domains"]["applicability"]["counts"]["modified"] == 1
    r = res["domains"]["risk"]
    assert r["counts"]["added"] == 1
    assert r["counts"]["removed"] == 1
    assert r["counts"]["modified"] == 1
    assert r["modified"][0]["changes"]["RiskLevel"] == {"from": "low", "to": "critical"}


def test_identical_scans_no_changes(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir / "r1"; target = cfg.runs_dir / "r2"
    for r, rid in [(base, "r1"), (target, "r2")]:
        _write_manifest(r, run_id=rid)
        _write_csv(r/"output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("a.sys", "a" * 64)])
        _write_csv(r/"output/blocklist_results.csv", BLOCKLIST_HEADER, [_blocklist_row("a.sys", "a" * 64, "NO_SHA256_MATCH_FOUND")])
        _write_csv(r/"output/driver_level_results.csv", CVE_HEADER, [_cve_row("a.sys", "a" * 64, "CVE-2020-0001", "LOW", "2.0", "NO_DIRECT_DRIVER_COMPONENT_SIGNAL")])
        evidence = {
            "DriverName": "a.sys",
            "DriverSHA256": "a" * 64,
            "CVE_ID": "CVE-2020-0001",
            "Severity": "LOW",
            "CVSSScore": "2.0",
            "AnalysisStatus": "MATCHED",
            "Description": "Fixture evidence",
        }
        _write_csv(r/"output/nvd_results.csv", NVD_HEADER, [evidence])
        _write_csv(r/"output/validated_cve_results.csv", VALIDATED_HEADER, [{**evidence, "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW"}])
        _write_csv(r/"output/applicability_results.csv", APPLICABILITY_HEADER, [{**evidence, "ValidationStatus": "POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW", "ApplicabilityStatus": "REQUIRES_REVIEW"}])
        _write_csv(r/"output/driver_risk_assessment.csv", RISK_HEADER, [_risk_row("a.sys", "a" * 64, "10", "NO_DIRECT_RISK_SIGNAL_FOUND")])
    svc = ComparisonService(config=cfg)
    res = svc.compare_runs("r1","r2")
    assert res["status"] == "ok"
    for dom in ["drivers","blocklist","nvd_evidence","validated_cves","applicability","cves","risk"]:
        assert res["domains"][dom]["counts"]["added"] == 0
        assert res["domains"][dom]["counts"]["removed"] == 0
        assert res["domains"][dom]["counts"]["modified"] == 0


def test_missing_hashes_use_name_only_and_not_removed(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir / "r1"; target = cfg.runs_dir / "r2"
    _write_manifest(base, run_id="r1"); _write_manifest(target, run_id="r2")
    _write_csv(base/"output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("x.sys", "", company="A")])
    _write_csv(target/"output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("x.sys", "MISSING_OR_INVALID_SHA256", company="A2")])
    # other domains present but empty
    for r in [base,target]:
        _write_csv(r/"output/blocklist_results.csv", BLOCKLIST_HEADER, [])
        _write_csv(r/"output/driver_level_results.csv", CVE_HEADER, [])
        _write_csv(r/"output/driver_risk_assessment.csv", RISK_HEADER, [])
    res = ComparisonService(config=cfg).compare_runs("r1","r2")
    d = res["domains"]["drivers"]
    assert d["counts"]["added"] == 0
    assert d["counts"]["removed"] == 0
    assert d["counts"]["modified"] == 1
    assert d["modified"][0]["identity_basis"] == "name_only"


def test_sha256_is_preferred_over_same_name_fallback(tmp_path: Path):
    cfg = seed_two_runs(tmp_path)
    base = cfg.runs_dir / "run_base"
    target = cfg.runs_dir / "run_target"
    _write_csv(base / "output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("same.sys", "a" * 64)])
    _write_csv(target / "output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("same.sys", "b" * 64)])

    diff = ComparisonService(config=cfg).compare_runs("run_base", "run_target")["domains"]["drivers"]
    assert diff["counts"]["added"] == 1
    assert diff["counts"]["removed"] == 1
    assert diff["counts"]["modified"] == 0
    assert {item["identity_basis"] for item in diff["added"] + diff["removed"]} == {"sha256"}


def test_risk_category_changes_detect_increases_and_decreases(tmp_path: Path):
    cfg = seed_two_runs(tmp_path)
    base = cfg.runs_dir / "run_base"
    target = cfg.runs_dir / "run_target"
    _write_csv(base / "output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "100", "CRITICAL_INVESTIGATION_PRIORITY"),
        _risk_row("b.sys", "b" * 64, "10", "NO_DIRECT_RISK_SIGNAL_FOUND"),
    ])
    _write_csv(target / "output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "10", "NO_DIRECT_RISK_SIGNAL_FOUND"),
        _risk_row("b.sys", "b" * 64, "100", "CRITICAL_INVESTIGATION_PRIORITY"),
    ])

    diff = ComparisonService(config=cfg).compare_runs("run_base", "run_target")["domains"]["risk"]
    changes = {item["driver_name"]: item["changes"]["RiskLevel"] for item in diff["modified"]}
    assert changes == {
        "a.sys": {"from": "critical", "to": "low"},
        "b.sys": {"from": "low", "to": "critical"},
    }


@pytest.mark.parametrize(
    ("filename", "header", "domain"),
    [
        ("drivers_enriched.csv", ["Name", "SHA256"], "drivers"),
        ("blocklist_results.csv", ["Name", "SHA256"], "blocklist"),
        ("driver_level_results.csv", ["DriverName", "DriverSHA256"], "cves"),
        ("driver_risk_assessment.csv", ["Name", "SHA256"], "risk"),
    ],
)
def test_missing_required_columns_mark_domain_incomplete(tmp_path: Path, filename, header, domain):
    cfg = seed_two_runs(tmp_path)
    target = cfg.runs_dir / "run_target" / "output" / filename
    _write_csv(target, header, [])

    comparison = ComparisonService(config=cfg).compare_runs("run_base", "run_target")
    assert comparison["status"] == "incomplete"
    assert comparison["domains"][domain]["incomplete"] is True


def test_zero_byte_and_unreadable_csvs_are_incomplete(tmp_path: Path):
    cfg = seed_two_runs(tmp_path)
    target_output = cfg.runs_dir / "run_target" / "output"
    empty_cve_file = target_output / "driver_level_results.csv"
    empty_cve_file.write_bytes(b"")

    comparison = ComparisonService(config=cfg).compare_runs("run_base", "run_target")
    assert comparison["domains"]["cves"]["incomplete"] is True

    driver_file = target_output / "drivers_enriched.csv"
    driver_file.unlink()
    driver_file.mkdir()
    comparison = ComparisonService(config=cfg).compare_runs("run_base", "run_target")
    assert comparison["domains"]["drivers"]["incomplete"] is True
    assert any("failed to read" in reason for reason in comparison["incomplete_reasons"])


@pytest.mark.parametrize(
    ("final_name", "earlier_name", "header", "row", "domain"),
    [
        (
            "drivers_enriched.csv",
            "drivers.csv",
            ["Name", "DisplayName", "State", "StartMode", "Started", "Status", "ServiceType", "PathName", "ResolvedPath", "PathExists"],
            {"Name": "a.sys", "DisplayName": "a.sys", "PathName": "C:/a.sys"},
            "drivers",
        ),
        (
            "driver_level_results.csv",
            "cve_evidence_results.csv",
            CVE_HEADER,
            _cve_row("a.sys", "a" * 64, "CVE-2024-1234", "HIGH", "8.0", "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW"),
            "cves",
        ),
    ],
)
def test_missing_final_output_does_not_fall_back_to_earlier_stage(
    tmp_path: Path, final_name, earlier_name, header, row, domain
):
    cfg = seed_two_runs(tmp_path)
    target_output = cfg.runs_dir / "run_target" / "output"
    (target_output / final_name).unlink()
    _write_csv(target_output / earlier_name, header, [row])

    comparison = ComparisonService(config=cfg).compare_runs("run_base", "run_target")
    assert comparison["status"] == "incomplete"
    assert comparison["domains"][domain]["incomplete"] is True
    assert comparison["domains"][domain]["target_available"] is False


def test_different_os_runs_marked_incomplete(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir / "r1"; target = cfg.runs_dir / "r2"
    _write_manifest(base, run_id="r1", platform="win32")
    _write_manifest(target, run_id="r2", platform="darwin")
    # include outputs to prove we still don't compare as equivalent
    for r in [base,target]:
        _write_csv(r/"output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("a.sys", "a" * 64)])
        _write_csv(r/"output/blocklist_results.csv", BLOCKLIST_HEADER, [])
        _write_csv(r/"output/driver_level_results.csv", CVE_HEADER, [])
        _write_csv(r/"output/driver_risk_assessment.csv", RISK_HEADER, [])
    res = ComparisonService(config=cfg).compare_runs("r1","r2")
    assert res["status"] == "incomplete"
    assert res["comparable"] is False
    assert any("different platforms" in r.lower() for r in res["incomplete_reasons"])


def test_empty_input_file_and_incomplete_scan(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir / "r1"; target = cfg.runs_dir / "r2"
    _write_manifest(base, run_id="r1")
    _write_manifest(target, run_id="r2", status="partial")
    # base has all outputs
    _write_csv(base/"output/drivers_enriched.csv", DRIVER_HEADER, [])
    _write_csv(base/"output/blocklist_results.csv", BLOCKLIST_HEADER, [])
    _write_csv(base/"output/driver_level_results.csv", CVE_HEADER, [])
    _write_csv(base/"output/driver_risk_assessment.csv", RISK_HEADER, [])
    # target missing cve/risk outputs (incomplete scan)
    _write_csv(target/"output/drivers_enriched.csv", DRIVER_HEADER, [])
    _write_csv(target/"output/blocklist_results.csv", BLOCKLIST_HEADER, [])
    res = ComparisonService(config=cfg).compare_runs("r1","r2")
    assert res["status"] == "incomplete"
    assert res["domains"]["drivers"]["incomplete"] is True
    assert res["domains"]["cves"]["incomplete"] is True
    assert res["domains"]["risk"]["incomplete"] is True


def test_failed_running_and_partial_runs_are_not_compared_as_completed(tmp_path: Path):
    cfg = seed_two_runs(tmp_path)
    target_manifest_path = cfg.runs_dir / "run_target" / "manifest.json"
    target_manifest = json.loads(target_manifest_path.read_text(encoding="utf-8"))
    target_manifest["status"] = "running"
    target_manifest_path.write_text(json.dumps(target_manifest), encoding="utf-8")

    running_comparison = ComparisonService(config=cfg).compare_runs("run_base", "run_target")
    assert running_comparison["status"] == "incomplete"
    assert running_comparison["comparable"] is False
    assert not running_comparison["domains"]["cves"].get("added")
    assert any("completed successfully" in reason for reason in running_comparison["incomplete_reasons"])

    target_manifest["status"] = "partial"
    target_manifest_path.write_text(json.dumps(target_manifest), encoding="utf-8")
    latest = ComparisonService(config=cfg).latest_comparison()
    assert latest["found"] is False
    assert latest["status"] == "not_enough_runs"


def test_invalid_run_ids_and_missing_runs(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    svc = ComparisonService(config=cfg)
    bad = svc.compare_runs("../x","r2")
    assert bad["found"] is False
    missing = svc.compare_runs("r1","r2")
    assert missing["status"] == "not_found"


def test_api_comparison_endpoints(tmp_path: Path, monkeypatch):
    cfg = seed_two_runs(tmp_path)
    import app.routes.comparisons as comp_route
    monkeypatch.setattr(comp_route, "comparison_service", ComparisonService(config=cfg))
    client = TestClient(app)

    r = client.get("/api/monitor/comparisons/latest")
    assert r.status_code == 200
    body = r.json()
    assert body["found"] is True
    assert body["base_run"]["run_id"] == "run_base"
    assert body["target_run"]["run_id"] == "run_target"

    r = client.get("/api/monitor/comparisons", params={"base_run_id":"run_base","target_run_id":"run_target","driver":"a.sys"})
    assert r.status_code == 200
    body = r.json()
    assert body["driver_filter"] == "a.sys"
    assert body["domains"]["drivers"]["counts"]["filtered"] is True

    r = client.get("/api/monitor/comparisons/driver", params={"driver":"a.sys"})
    assert r.status_code == 200

    r = client.get("/api/monitor/comparisons/history?limit=5")
    assert r.status_code == 200
    assert r.json()["total"] >= 1

    r = client.get("/api/monitor/comparisons", params={"base_run_id":"../bad","target_run_id":"x"})
    assert r.status_code == 400
