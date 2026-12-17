from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.main import app
from app.services.alert_service import AlertService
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
RISK_HEADER = [
    "Name", "DisplayName", "SHA256", "DriverSHA256", "BlocklistAssessment",
    "BlocklistMatch", "UniqueCVECount", "CVEIDs", "HighestCVSSScore",
    "HighestCVESeverity", "DriverLevelCVEAssessment", "SignatureAssessment",
    "RiskPriorityScore", "RiskCategory", "RiskAssessmentReason",
    "HumanReviewRequired", "ConfirmedVulnerable",
]


def _write_manifest(run_dir: Path, *, run_id: str, status="success", platform="win32", started_at="2026-01-01T00:00:00+00:00", device_id: str | None = None):
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "output").mkdir(exist_ok=True)
    (run_dir / "logs").mkdir(exist_ok=True)
    if platform != "win32" and status == "success":
        status = "partial"
    manifest = {
        "run_id": run_id,
        "status": status,
        "platform": platform,
        "started_at": started_at,
        "ended_at": started_at,
        "stages": [
            {
                "name": name,
                "status": "skipped" if platform != "win32" and name in {"driver_discovery", "metadata_collection"} else "success",
            }
            for name in PIPELINE_STAGES
        ],
        "run_dir": str(run_dir),
    }
    if device_id:
        manifest["device"] = {"device_id": device_id}
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def _write_csv(path: Path, header: list[str], rows: list[dict[str, str]]):
    path.parent.mkdir(parents=True, exist_ok=True)
    import csv
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header); w.writeheader(); [w.writerow(r) for r in rows]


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


def make_cfg(tmp_path: Path) -> MonitorConfig:
    proj = tmp_path / "proj"
    runs = proj / "monitoring" / "runs"; state = proj / "monitoring" / "state"
    runs.mkdir(parents=True); state.mkdir(parents=True)
    return MonitorConfig(project_root=proj, runs_dir=runs, state_dir=state, latest_success_file=state/"latest_success.json", latest_run_file=state/"latest_run.json", lock_file=state/"monitor.lock", stages=[])


def seed_runs(cfg: MonitorConfig):
    base = cfg.runs_dir / "run_base"; target = cfg.runs_dir / "run_target"
    _write_manifest(base, run_id="run_base", started_at="2026-01-01T00:00:00+00:00")
    _write_manifest(target, run_id="run_target", started_at="2026-01-02T00:00:00+00:00")
    _write_csv(base/"output/drivers_enriched.csv", DRIVER_HEADER, [
        _driver_row("a.sys", "a" * 64, company="A", version="1", signer="A", path="C:/a.sys")
    ])
    _write_csv(target/"output/drivers_enriched.csv", DRIVER_HEADER, [
        _driver_row("a.sys", "a" * 64, company="A", version="2", signer="A2", path="C:/new/a.sys")
    ])
    _write_csv(base/"output/blocklist_results.csv", BLOCKLIST_HEADER, [
        _blocklist_row("a.sys", "a" * 64, "NO_SHA256_MATCH_FOUND")
    ])
    _write_csv(target/"output/blocklist_results.csv", BLOCKLIST_HEADER, [
        _blocklist_row("a.sys", "a" * 64, "POTENTIAL_DENY_MATCH", "rule-a")
    ])
    _write_csv(base/"output/driver_level_results.csv", CVE_HEADER, [])
    _write_csv(target/"output/driver_level_results.csv", CVE_HEADER, [
        _cve_row("a.sys", "a" * 64, "CVE-2024-1234", "HIGH", "8.1", "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW")
    ])
    _write_csv(base/"output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "10", "NO_DIRECT_RISK_SIGNAL_FOUND")
    ])
    _write_csv(target/"output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "100", "CRITICAL_INVESTIGATION_PRIORITY")
    ])
    return base, target


def test_alert_generation_categories_and_severity(tmp_path: Path):
    cfg = make_cfg(tmp_path); seed_runs(cfg)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    res = svc.refresh_from_latest_comparison(force=True)
    assert res["ok"] is True
    items = svc.list_alerts()["items"]
    cats = {i["category"] for i in items}
    assert "new_cve_association" in cats
    assert "new_vulnerable_driver_candidate" in cats
    assert "new_blocklist_match" in cats
    assert "risk_level_increased" in cats
    assert "new_high_critical_risk" in cats
    assert "important_driver_metadata_change" in cats
    # severity checks
    sev = {i["category"]: i["severity"] for i in items if i["category"] in {"new_blocklist_match","risk_level_increased","new_high_critical_risk"}}
    assert sev["new_blocklist_match"] == "critical"
    assert sev["risk_level_increased"] == "critical"


def test_duplicate_prevention_and_repeat(tmp_path: Path):
    cfg = make_cfg(tmp_path); seed_runs(cfg)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    first = svc.refresh_from_latest_comparison(force=True)
    count1 = len(svc.list_alerts()["items"])
    second = svc.refresh_from_latest_comparison(force=True)
    count2 = len(svc.list_alerts()["items"])
    assert count1 == count2
    assert second["stats"]["repeated"] >= 1


def test_ack_resolve_and_reopen(tmp_path: Path):
    cfg = make_cfg(tmp_path); seed_runs(cfg)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    svc.refresh_from_latest_comparison(force=True)
    alert = svc.list_alerts()["items"][0]
    ack = svc.acknowledge(alert["alert_id"], "reviewing")
    assert ack["status"] == "acknowledged"
    res = svc.resolve(alert["alert_id"], "done")
    assert res["status"] == "resolved"
    # force reprocess same comparison -> should reopen
    svc.refresh_from_latest_comparison(force=True)
    reopened = svc.get_alert(alert["alert_id"])
    assert reopened["status"] == "open"
    assert reopened["state"] in {"reopened","repeated","new"}


def test_incomplete_or_different_platform_no_alerts(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir/"r1"; target = cfg.runs_dir/"r2"
    _write_manifest(base, run_id="r1", platform="win32")
    _write_manifest(target, run_id="r2", platform="darwin")
    for r in [base,target]:
        _write_csv(r/"output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("a.sys", "a" * 64)])
        _write_csv(r/"output/blocklist_results.csv", BLOCKLIST_HEADER, [])
        _write_csv(r/"output/driver_level_results.csv", CVE_HEADER, [])
        _write_csv(r/"output/driver_risk_assessment.csv", RISK_HEADER, [])
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    res = svc.refresh_from_latest_comparison(force=True)
    assert res["ok"] is False
    assert len(svc._load_alerts()) == 0


def test_partial_same_platform_run_does_not_generate_alerts(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    seed_runs(cfg)
    target_manifest = cfg.runs_dir / "run_target" / "manifest.json"
    manifest = json.loads(target_manifest.read_text(encoding="utf-8"))
    manifest["status"] = "partial"
    target_manifest.write_text(json.dumps(manifest), encoding="utf-8")

    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    result = svc.refresh_from_latest_comparison(force=True)
    assert result["ok"] is False
    assert result["generated"] == 0
    assert svc._load_alerts() == []


def test_removed_blocklist_match_is_not_reported_as_new(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base, target = seed_runs(cfg)
    _write_csv(base / "output/blocklist_results.csv", BLOCKLIST_HEADER, [
        _blocklist_row("a.sys", "a" * 64, "POTENTIAL_DENY_MATCH", "rule-a")
    ])
    _write_csv(target / "output/blocklist_results.csv", BLOCKLIST_HEADER, [
        _blocklist_row("a.sys", "a" * 64, "NO_SHA256_MATCH_FOUND")
    ])

    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    result = svc.refresh_from_latest_comparison(force=True)
    assert result["ok"] is True
    assert all(item["category"] != "new_blocklist_match" for item in svc._load_alerts())


def test_incomplete_risk_category_does_not_create_risk_level_alert(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base, target = seed_runs(cfg)
    _write_csv(base / "output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "40", "INCOMPLETE_EVIDENCE")
    ])
    _write_csv(target / "output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "60", "MEDIUM_INVESTIGATION_PRIORITY")
    ])

    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    result = svc.refresh_from_latest_comparison(force=True)
    assert result["ok"] is True
    categories = {item["category"] for item in svc._load_alerts()}
    assert "risk_level_increased" not in categories
    assert "new_high_critical_risk" not in categories


def test_missing_sha_and_invalid_cve_handling(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir/"r1"; target = cfg.runs_dir/"r2"
    _write_manifest(base, run_id="r1"); _write_manifest(target, run_id="r2", started_at="2026-01-02T00:00:00+00:00")
    _write_csv(base/"output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("x.sys", "")])
    _write_csv(target/"output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("x.sys", "")])
    _write_csv(base/"output/blocklist_results.csv", BLOCKLIST_HEADER, [])
    _write_csv(target/"output/blocklist_results.csv", BLOCKLIST_HEADER, [])
    _write_csv(base/"output/driver_level_results.csv", CVE_HEADER, [])
    _write_csv(target/"output/driver_level_results.csv", CVE_HEADER, [
        _cve_row("x.sys", "", "NOT-A-CVE", "HIGH", "8.0", "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW"),
        _cve_row("x.sys", "", "CVE-2024-9999", "HIGH", "8.0", "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW"),
    ])
    _write_csv(base/"output/driver_risk_assessment.csv", RISK_HEADER, [])
    _write_csv(target/"output/driver_risk_assessment.csv", RISK_HEADER, [])
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    svc.refresh_from_latest_comparison(force=True)
    items = svc.list_alerts(driver="x.sys")["items"]
    # invalid CVE should not create new_cve_association alert
    assert all(i.get("cve_id") != "NOT-A-CVE" for i in items)
    assert any(i.get("cve_id") == "CVE-2024-9999" for i in items)
    # missing sha is preserved as None/empty
    assert any(i.get("driver_name") == "x.sys" for i in items)


def test_api_alerts_filters_and_actions(tmp_path: Path, monkeypatch):
    cfg = make_cfg(tmp_path); seed_runs(cfg)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    svc.refresh_from_latest_comparison(force=True)

    import app.routes.alerts as alerts_route
    monkeypatch.setattr(alerts_route, "alert_service", svc)
    client = TestClient(app)

    r = client.get("/api/alerts")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] >= 1

    r = client.get("/api/alerts/summary")
    assert r.status_code == 200
    assert "critical_high_open" in r.json()
    assert "open_critical" in r.json()
    assert "open_high" in r.json()

    alert_id = body["items"][0]["alert_id"]
    r = client.get(f"/api/alerts/{alert_id}")
    assert r.status_code == 200

    r = client.patch(f"/api/alerts/{alert_id}/acknowledge", json={"note":"triage"})
    assert r.status_code == 200
    assert r.json()["status"] == "acknowledged"

    r = client.get("/api/alerts", params={"status":"acknowledged"})
    assert r.status_code == 200
    assert all(i["status"] == "acknowledged" for i in r.json()["items"])

    r = client.patch(f"/api/alerts/{alert_id}/resolve", json={"note":"resolved"})
    assert r.status_code == 200
    assert r.json()["status"] == "resolved"

    r = client.get("/api/alerts/history")
    assert r.status_code == 200
    assert r.json()["total"] >= 1


def test_alert_summary_distinguishes_empty_unreadable_and_open_severity_counts(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))

    empty = svc.summary()
    assert empty["available"] is True
    assert empty["source_exists"] is False
    assert empty["total"] == 0

    svc._save_alerts([
        {"alert_id": "critical-open", "severity": "critical", "status": "open", "review_status": "open"},
        {"alert_id": "high-open", "severity": "high", "status": "open", "review_status": "open"},
        {"alert_id": "high-acknowledged", "severity": "high", "status": "acknowledged", "review_status": "acknowledged"},
    ])
    counts = svc.summary()
    assert counts["critical_high_open"] == 2
    assert counts["open_critical"] == 1
    assert counts["open_high"] == 1
    assert counts["requiring_analyst_review"] == 2

    svc.alerts_file.write_text("{invalid json", encoding="utf-8")
    unavailable = svc.summary()
    assert unavailable["available"] is False
    assert unavailable["total"] == 0
    assert unavailable["error"]


def test_alerts_are_not_attached_to_a_different_inventory_scan(tmp_path: Path):
    cfg = make_cfg(tmp_path); seed_runs(cfg)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))

    result = svc.refresh_from_latest_comparison(force=True, expected_target_run_id="some_other_scan")

    assert result["ok"] is False
    assert "does not match" in result["message"]
    assert svc._load_alerts() == []


def test_successful_alert_carries_inventory_scan_and_device(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    base = cfg.runs_dir / "run_base"
    target = cfg.runs_dir / "run_target"
    device_id = "a" * 32
    _write_manifest(base, run_id="run_base", started_at="2026-01-01T00:00:00+00:00", device_id=device_id)
    _write_manifest(target, run_id="run_target", started_at="2026-01-02T00:00:00+00:00", device_id=device_id)
    for run in (base, target):
        _write_csv(run / "output/drivers_enriched.csv", DRIVER_HEADER, [_driver_row("a.sys", "a" * 64)])
        _write_csv(run / "output/blocklist_results.csv", BLOCKLIST_HEADER, [_blocklist_row("a.sys", "a" * 64, "NO_SHA256_MATCH_FOUND")])
        _write_csv(run / "output/driver_level_results.csv", CVE_HEADER, [])
        _write_csv(run / "output/driver_risk_assessment.csv", RISK_HEADER, [_risk_row("a.sys", "a" * 64, "10", "NO_DIRECT_RISK_SIGNAL_FOUND")])
    _write_csv(target / "output/blocklist_results.csv", BLOCKLIST_HEADER, [_blocklist_row("a.sys", "a" * 64, "POTENTIAL_DENY_MATCH", "rule-a")])

    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    result = svc.refresh_from_latest_comparison(force=True, expected_target_run_id="run_target")
    assert result["ok"] is True
    alerts = svc._load_alerts()
    assert alerts
    assert all(a.get("inventory_scan_id") == "run_target" for a in alerts)
    assert all(a.get("device_id") == device_id for a in alerts)


def test_missing_hash_generates_evidence_quality_alert_and_resolves(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    seed_runs(cfg)
    # Target row loses its hash: identity fallback is a driver name.
    _write_csv(cfg.runs_dir / "run_target" / "output/drivers_enriched.csv", DRIVER_HEADER, [
        _driver_row("a.sys", "")
    ])

    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    svc.refresh_from_latest_comparison(force=True)
    missing = [a for a in svc._load_alerts() if a["category"] == "missing_driver_identity"]
    assert len(missing) == 1
    assert missing[0]["severity"] == "medium"
    assert missing[0]["sha256"] is None
    assert "not a vulnerability finding" in missing[0]["explanation"]

    # A later scan restores the hash -> the evidence-quality alert auto-resolves.
    run3 = cfg.runs_dir / "run_restored"
    _write_manifest(run3, run_id="run_restored", started_at="2026-01-03T00:00:00+00:00")
    _write_csv(run3 / "output/drivers_enriched.csv", DRIVER_HEADER, [
        _driver_row("a.sys", "a" * 64)
    ])
    _write_csv(run3 / "output/blocklist_results.csv", BLOCKLIST_HEADER, [
        _blocklist_row("a.sys", "a" * 64, "POTENTIAL_DENY_MATCH", "rule-a")
    ])
    _write_csv(run3 / "output/driver_level_results.csv", CVE_HEADER, [
        _cve_row("a.sys", "a" * 64, "CVE-2024-1234", "HIGH", "8.1", "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW")
    ])
    _write_csv(run3 / "output/driver_risk_assessment.csv", RISK_HEADER, [
        _risk_row("a.sys", "a" * 64, "100", "CRITICAL_INVESTIGATION_PRIORITY")
    ])
    svc.refresh_from_latest_comparison(force=True)
    resolved = [a for a in svc._load_alerts() if a["category"] == "missing_driver_identity"]
    assert resolved[0]["status"] == "resolved"


def test_failed_scan_alert_is_operational_and_deduplicated(tmp_path: Path):
    cfg = make_cfg(tmp_path)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))

    first = svc.record_scan_failure(run_id="run_failed", error="stage crashed", platform="win32")
    second = svc.record_scan_failure(run_id="run_failed", error="stage crashed", platform="win32")

    assert first is not None
    assert second is None
    alerts = svc._load_alerts()
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["category"] == "monitoring_scan_failed"
    assert alert["inventory_scan_id"] == "run_failed"
    assert "not a vulnerability finding" in alert["explanation"]
    assert svc.summary()["unread"] == 1


def test_summary_unread_counts_open_alerts_only(tmp_path: Path):
    cfg = make_cfg(tmp_path); seed_runs(cfg)
    svc = AlertService(config=cfg, comparison_service=ComparisonService(config=cfg))
    svc.refresh_from_latest_comparison(force=True)
    alerts = svc._load_alerts()
    assert alerts
    assert svc.summary()["unread"] == sum(1 for a in alerts if a["status"] == "open")

    svc.acknowledge(alerts[0]["alert_id"], "seen")
    assert svc.summary()["unread"] == sum(1 for a in svc._load_alerts() if a["status"] == "open")
    assert all(a["category"] != "confirmed_vulnerability" for a in svc._load_alerts())
