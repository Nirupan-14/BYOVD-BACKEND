from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.main import app
from app.services import ai_provider
from app.services.ai_context import build_evidence_context


def _fake_csv_env(tmp_path: Path):
    # minimal CSVs
    d = tmp_path / "data"; d.mkdir()
    (d/"drivers_enriched.csv").write_text("Name,SHA256,State,CompanyName,SignatureStatus\nA.sys,"+"a"*64+",Running,Acme,Signed\nB.sys,MISSING_OR_INVALID_SHA256,Stopped,Acme,Unknown\n", encoding="utf-8")
    (d/"blocklist_results.csv").write_text("Name,SHA256,AnalysisStatus\nA.sys,"+"a"*64+",NO_SHA256_MATCH\n", encoding="utf-8")
    (d/"nvd_results.csv").write_text("CVE_ID,DriverName,Severity,CVSSScore,Description\nCVE-2024-1111,A.sys,HIGH,8.8,test\n", encoding="utf-8")
    (d/"validated_cve_results.csv").write_text("CVE_ID,DriverName,ValidationStatus\nCVE-2024-1111,A.sys,validated\n", encoding="utf-8")
    (d/"applicability_results.csv").write_text("CVE_ID,DriverName,ApplicabilityStatus,ConfirmedVulnerable,HumanReviewRequired\nCVE-2024-1111,A.sys,PossiblyApplicable,NO,YES\n", encoding="utf-8")
    (d/"cve_evidence_results.csv").write_text("CVE_ID,DriverName,DriverSHA256,NVDStatus,EvidenceAssessment,EvidenceNote,ConfirmedVulnerable,HumanReviewRequired\nCVE-2024-1111,A.sys,"+"a"*64+",FOUND,POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW,Product match only,NO,YES\n", encoding="utf-8")
    (d/"driver_level_results.csv").write_text("CVE_ID,DriverName,DriverSHA256,DriverLevelAssessment,ConfirmedVulnerable,HumanReviewRequired\nCVE-2024-1111,A.sys,"+"a"*64+",POSSIBLE,NO,YES\n", encoding="utf-8")
    (d/"candidate_review.csv").write_text("CVE_ID,DriverName\nCVE-2024-1111,A.sys\n", encoding="utf-8")
    (d/"excluded_keyword_noise.csv").write_text("CVE_ID,DriverName,ExclusionReason\n", encoding="utf-8")
    (d/"applicability_summary.csv").write_text("CVE_ID,DriverName\n", encoding="utf-8")
    (d/"duplicate_driver_cve_records.csv").write_text("DriverSHA256,CVE_ID,RecordCount\n", encoding="utf-8")
    (d/"driver_risk_assessment.csv").write_text("Name,SHA256,RiskCategory,RiskPriorityScore,ConfirmedVulnerable,HumanReviewRequired,DriverLevelCVEAssessment,BlocklistAssessment\nA.sys,"+"a"*64+",HIGH,90,NO,YES,Strong candidate,NO_MATCH\nB.sys,,INCOMPLETE_EVIDENCE,20,NO,YES,No evidence,UNKNOWN\n", encoding="utf-8")
    return d


def _load_test_store(store, d: Path):
    source_paths = {
        "drivers_enriched": d/"drivers_enriched.csv",
        "drivers": d/"drivers_enriched.csv",
        "blocklist": d/"blocklist_results.csv",
        "nvd": d/"nvd_results.csv",
        "validated_cve": d/"validated_cve_results.csv",
        "applicability": d/"applicability_results.csv",
        "cve_evidence": d/"cve_evidence_results.csv",
        "driver_level": d/"driver_level_results.csv",
        "non_driver": d/"candidate_review.csv",
        "excluded_candidates": d/"excluded_keyword_noise.csv",
        "applicability_summary": d/"applicability_summary.csv",
        "duplicate_driver_cve_records": d/"duplicate_driver_cve_records.csv",
        "risk": d/"driver_risk_assessment.csv",
        "missing_hashes": d/"drivers_enriched.csv",
    }
    store.refresh(source_paths=source_paths, monitoring_run=None)


def test_build_evidence_context_uses_actual_data_and_missing_hashes(tmp_path: Path, monkeypatch):
    d = _fake_csv_env(tmp_path)
    # point data loader to temp CSVs
    from app.services import data_loader
    store = data_loader.store
    _load_test_store(store, d)

    ctx = build_evidence_context(question="How many drivers are missing SHA256 hashes?", driver=None, sha256=None, cve_id=None)
    assert any("Missing/invalid SHA256" in e["label"] for e in ctx["evidence"])
    text = ctx["context_text"]
    assert "drivers_enriched.csv" in text
    assert "Human review is required" in text


def test_build_evidence_context_driver_investigation_cites_sources(tmp_path: Path, monkeypatch):
    d = _fake_csv_env(tmp_path)
    from app.services import data_loader
    store = data_loader.store
    _load_test_store(store, d)

    ctx = build_evidence_context(question="Investigate A.sys and explain why risk is high", driver="A.sys")
    assert ctx["driver"]["Name"] == "A.sys"
    assert any(c["source"].startswith("driver_level") or c["source"] == "driver_level_results" for c in ctx["citations"])
    assert any(e["source"] == "driver_risk_assessment" for e in ctx["evidence"])
    assert any(e["source"] == "cve_evidence_results" for e in ctx["evidence"])
    assert any(e["source"] == "evidence_discrepancy" for e in ctx["evidence"])


def test_ai_status_and_missing_provider_key(monkeypatch):
    monkeypatch.setattr(ai_provider, "AI_PROVIDER", "groq")
    monkeypatch.setattr(ai_provider, "AI_API_KEY", "")
    client = TestClient(app)
    status = client.get("/api/ai/status")
    assert status.status_code == 200
    assert status.json()["enabled"] is False
    assert "api_key" not in status.json()
    assert "test-secret" not in status.text
    response = client.post("/api/ai/chat", json={"question": "What is in the project dataset?"})
    assert response.status_code == 503


def test_ai_investigation_by_sha256_returns_traceable_evidence(tmp_path: Path, monkeypatch):
    d = _fake_csv_env(tmp_path)
    from app.services import data_loader
    _load_test_store(data_loader.store, d)

    async def fake_generate_answer(**kwargs):
        return {"answer": "The stored evidence is inconclusive.", "provider": "groq", "model": "fake", "mode": "investigate"}

    monkeypatch.setattr("app.routes.ai.generate_answer", fake_generate_answer)
    monkeypatch.setattr("app.routes.ai.rate_limiter", type("RL", (), {"check": lambda *a, **k: None})())
    response = TestClient(app).post("/api/ai/investigate", json={"sha256": "a" * 64})
    assert response.status_code == 200
    body = response.json()
    assert body["driver"]["Name"] == "A.sys"
    assert body["human_review_required"] is True
    assert any(item["source_file"] == "cve_evidence_results.csv" for item in body["evidence"])
    linked_cve_records = [
        item for item in body["evidence"]
        if item["source_file"] == "cve_evidence_results.csv" and "verification:" in item["label"]
    ]
    assert linked_cve_records
    assert all(item["sha256"] == "a" * 64 for item in linked_cve_records)
    assert all(item["source_last_modified"] for item in linked_cve_records)


def _empty_project_store(tmp_path: Path, monkeypatch, missing_key: str | None = None):
    from app.services import analytics, data_loader
    from app.services import ai_context

    sources = {}
    for key in data_loader.DATA_SOURCES:
        path = tmp_path / f"{key}.csv"
        if key != missing_key:
            path.write_text("Name,SHA256\n", encoding="utf-8")
        sources[key] = path
    monkeypatch.setattr(data_loader, "DATA_SOURCES", sources)
    monkeypatch.setattr(data_loader, "SOURCE_META", {key: (key, "csv") for key in sources})
    empty_store = data_loader.DataStore()
    monkeypatch.setattr(ai_context, "store", empty_store)
    monkeypatch.setattr(analytics, "store", empty_store)
    return data_loader, ai_context, analytics


def test_ai_context_reports_missing_csv_and_empty_evidence(tmp_path: Path, monkeypatch):
    data_loader, ai_context, analytics = _empty_project_store(tmp_path, monkeypatch, "nvd")
    missing_context = build_evidence_context(question="Summarize the project dataset.")
    nvd_source = next(item for item in missing_context["sources_used"] if item["source"] == "nvd")
    assert nvd_source["available"] is False
    assert any("unavailable" in warning.lower() for warning in missing_context["warnings"])

    data_loader.DATA_SOURCES["nvd"].write_text("Name,SHA256\n", encoding="utf-8")
    empty_store = data_loader.DataStore()
    monkeypatch.setattr(ai_context, "store", empty_store)
    monkeypatch.setattr(analytics, "store", empty_store)
    empty_context = build_evidence_context(question="Summarize the project dataset.")
    assert all(source["row_count"] == 0 for source in empty_context["sources_used"])
    assert any("contains no records" in warning for warning in empty_context["warnings"])


def test_ai_provider_unavailable_and_timeout(monkeypatch):
    monkeypatch.setattr(ai_provider, "AI_PROVIDER", "groq")
    monkeypatch.setattr(ai_provider, "AI_API_KEY", "")
    status = ai_provider.provider_status()
    assert status["enabled"] is False

    # timeout
    monkeypatch.setattr(ai_provider, "AI_API_KEY", "test")
    class FakeClient:
        async def post(self, *a, **k):
            raise httpx.TimeoutException("timeout")
    import asyncio
    try:
        asyncio.run(ai_provider.generate_answer(question="hi", evidence_context={"context_text":"x"}, mode="chat", history=[], client=FakeClient()))
        assert False, "expected timeout"
    except Exception as e:
        assert "timed out" in str(e).lower() or "504" in str(e)


def test_ai_provider_configured_status_sanitizes_url(monkeypatch):
    monkeypatch.setattr(ai_provider, "AI_PROVIDER", "groq")
    monkeypatch.setattr(ai_provider, "AI_API_KEY", "test-secret")
    monkeypatch.setattr(ai_provider, "AI_BASE_URL", "https://user:pass@provider.example.test/openai/v1?token=url-secret#fragment")
    status = ai_provider.provider_status()
    assert status["configured"] is True
    assert status["enabled"] is True
    assert status["base_url"] == "https://provider.example.test"
    assert "secret" not in str(status).lower()


def test_ai_provider_rate_limit_and_upstream_errors_are_sanitized(monkeypatch):
    monkeypatch.setattr(ai_provider, "AI_PROVIDER", "groq")
    monkeypatch.setattr(ai_provider, "AI_API_KEY", "test")
    monkeypatch.setattr(ai_provider, "rate_limiter", type("RL", (), {"check": lambda *a, **k: None})())

    class FakeResponse:
        def __init__(self, status_code):
            self.status_code = status_code

    class FakeClient:
        def __init__(self, status_code):
            self.status_code = status_code

        async def post(self, *args, **kwargs):
            return FakeResponse(self.status_code)

    import asyncio
    from fastapi import HTTPException

    for status_code, expected in ((429, 429), (500, 502)):
        try:
            asyncio.run(ai_provider.generate_answer(
                question="project evidence",
                evidence_context={"context_text": "real evidence"},
                client=FakeClient(status_code),
            ))
            assert False, "expected provider error"
        except HTTPException as exc:
            assert exc.status_code == expected
            assert "provider" in str(exc.detail).lower()
            assert "secret" not in str(exc.detail).lower()


def test_cve_pipeline_stages_are_distinct_and_exact_miss_does_not_fallback(tmp_path: Path):
    d = _fake_csv_env(tmp_path)
    from app.services import data_loader
    _load_test_store(data_loader.store, d)

    stages = build_evidence_context(
        question="What is the difference between NVD candidates and driver-level evidence?"
    )
    summaries = [item for item in stages["evidence"] if "stage summary" in item["label"]]
    assert {item["source"] for item in summaries} == {
        "nvd_results", "validated_cve_results", "applicability_results", "cve_evidence_results",
        "driver_level_results", "candidate_review", "excluded_keyword_noise",
    }
    nvd = next(item for item in summaries if item["source"] == "nvd_results")
    driver_level = next(item for item in summaries if item["source"] == "driver_level_results")
    assert nvd["record"]["record_count"] == 1
    assert nvd["record"]["records_without_cve_id"] == 0
    assert driver_level["record"]["record_count"] == 1
    assert driver_level["record"]["confirmed_vulnerable_yes"] == 0
    assert "not interchangeable" in next(
        citation["note"] for citation in stages["citations"] if citation["source"] == "nvd_results"
    )

    missing = build_evidence_context(question="Investigate CVE-2025-9999")
    assert missing["cve_lookup_rows"] == []
    assert any("CVE-2025-9999 was not found" in warning for warning in missing["warnings"])
    assert not any(
        item.get("record", {}).get("CVE_ID") == "CVE-2024-1111"
        for item in missing["evidence"]
    )


def test_risk_question_lists_actual_investigation_rows(tmp_path: Path):
    d = _fake_csv_env(tmp_path)
    from app.services import data_loader
    _load_test_store(data_loader.store, d)

    ctx = build_evidence_context(question="Which drivers require investigation?")
    finding = next(item for item in ctx["evidence"] if "Drivers requiring investigation" in item["label"])
    assert finding["record"]["count"] == 2
    assert {row["Name"] for row in finding["record"]["rows"]} == {"A.sys", "B.sys"}
    assert all(row["ConfirmedVulnerable"] == "NO" for row in finding["record"]["rows"])


def test_applessd_investigation_by_name_and_filename_alias(tmp_path: Path):
    d = _fake_csv_env(tmp_path)
    sha = "8" * 64
    (d/"drivers_enriched.csv").write_text(
        "Name,SHA256,FileVersion,CompanyName,ProductName,OriginalFilename,SignatureStatus\n"
        f"AppleSSD,{sha},6.1.7800.1,Apple Inc.,Boot Camp,AppleSSD.sys,Valid\n",
        encoding="utf-8",
    )
    for filename, headers, rows in [
        ("nvd_results.csv", "CVE_ID,DriverName,DriverSHA256,Severity\n",
         f"CVE-2014-1253,AppleSSD,{sha},MEDIUM\nCVE-2021-30675,AppleSSD,{sha},HIGH\n"),
        ("validated_cve_results.csv", "CVE_ID,DriverName,DriverSHA256,ValidationStatus\n",
         f"CVE-2014-1253,AppleSSD,{sha},POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW\nCVE-2021-30675,AppleSSD,{sha},POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW\n"),
        ("applicability_results.csv", "CVE_ID,DriverName,DriverSHA256,ApplicabilityStatus,HumanReviewRequired\n",
         f"CVE-2014-1253,AppleSSD,{sha},PRODUCT_IDENTITY_REQUIRES_MANUAL_CONFIRMATION,YES\nCVE-2021-30675,AppleSSD,{sha},PRODUCT_IDENTITY_REQUIRES_MANUAL_CONFIRMATION,YES\n"),
        ("cve_evidence_results.csv", "CVE_ID,DriverName,DriverSHA256,EvidenceAssessment,ConfirmedVulnerable,HumanReviewRequired\n",
         f"CVE-2014-1253,AppleSSD,{sha},POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW,NO,YES\nCVE-2021-30675,AppleSSD,{sha},POTENTIAL_PRODUCT_MATCH_REQUIRES_REVIEW,NO,YES\n"),
        ("driver_level_results.csv", "CVE_ID,DriverName,DriverSHA256,DriverComponentAssessment,DriverLevelAssessment,ConfirmedVulnerable,HumanReviewRequired\n",
         f"CVE-2014-1253,AppleSSD,{sha},DIFFERENT_DRIVER_FILENAME_REQUIRES_REVIEW,DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW,NO,YES\nCVE-2021-30675,AppleSSD,{sha},NO_DRIVER_FILENAME_IN_CVE_DESCRIPTION,PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED,NO,YES\n"),
        ("driver_risk_assessment.csv", "Name,SHA256,RiskCategory,ConfirmedVulnerable,HumanReviewRequired\n",
         f"AppleSSD,{sha},MEDIUM_INVESTIGATION_PRIORITY,NO,YES\n"),
    ]:
        (d/filename).write_text(headers + rows, encoding="utf-8")

    from app.services import data_loader
    _load_test_store(data_loader.store, d)
    ctx = build_evidence_context(question="Explain AppleSSD's CVE evidence.")
    assert ctx["driver"]["Name"] == "AppleSSD"
    assert ctx["driver"]["SHA256"] == sha
    records = [
        item for item in ctx["evidence"]
        if item["source"] == "driver_level_results" and "assessment record" in item["label"].lower()
    ]
    assert len(records) == 2
    assert all(item["record"]["ConfirmedVulnerable"] == "NO" for item in records)
    assert all("assessment record" in item["label"].lower() for item in records)
    assert {item["record"]["DriverLevelAssessment"] for item in records} == {
        "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW",
        "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED",
    }


def test_investigation_endpoint_accepts_cve_only_with_local_evidence(tmp_path: Path, monkeypatch):
    d = _fake_csv_env(tmp_path)
    from app.services import data_loader
    _load_test_store(data_loader.store, d)

    async def fake_generate_answer(**kwargs):
        assert kwargs["evidence_context"]["cve_lookup_rows"]
        return {"answer": "Local CVE evidence found.", "provider": "groq", "model": "fake", "mode": "investigate"}

    monkeypatch.setattr("app.routes.ai.generate_answer", fake_generate_answer)
    monkeypatch.setattr("app.routes.ai.rate_limiter", type("RL", (), {"check": lambda *a, **k: None})())
    response = TestClient(app).post("/api/ai/investigate", json={"cve_id": "CVE-2024-1111"})
    assert response.status_code == 200
    assert any(item["cve_id"] == "CVE-2024-1111" for item in response.json()["evidence"])


def test_validated_cve_records_are_not_mislabeled_as_driver_level_evidence(tmp_path: Path):
    d = _fake_csv_env(tmp_path)
    (d/"driver_level_results.csv").write_text(
        "CVE_ID,DriverName,DriverSHA256,DriverLevelAssessment\n",
        encoding="utf-8",
    )
    from app.services import data_loader
    _load_test_store(data_loader.store, d)

    ctx = build_evidence_context(question="Investigate A.sys and explain the CVE evidence.", driver="A.sys")
    assert any(item["source"] == "validated_cve_results" for item in ctx["evidence"])
    assert not any(
        item["source"] == "driver_level_results" and "assessment record" in item["label"].lower()
        for item in ctx["evidence"]
    )


def test_monitoring_history_uses_manifest_timestamps_and_separates_completed_scan(tmp_path: Path, monkeypatch):
    from app.services import ai_context
    from app.services.ai_data_retrieval import AIDataRetrievalService
    from monitoring.config import MonitorConfig

    runs_dir = tmp_path / "runs"
    state_dir = tmp_path / "state"
    run_records = [
        ("old-success", {"run_id": "old-success", "status": "success", "started_at": "2025-01-01T10:00:00+00:00", "ended_at": "2025-01-01T10:10:00+00:00"}),
        ("new-failed", {"run_id": "new-failed", "status": "failed", "started_at": "2025-01-02T10:00:00+00:00", "ended_at": "2025-01-02T10:10:00+00:00"}),
        ("active", {"run_id": "active", "status": "running", "started_at": "2025-01-03T10:00:00+00:00", "ended_at": None}),
    ]
    for folder, manifest in run_records:
        run_dir = runs_dir / folder
        run_dir.mkdir(parents=True)
        (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    broken = runs_dir / "broken"
    broken.mkdir()
    (broken / "manifest.json").write_text("{invalid", encoding="utf-8")
    state_dir.mkdir()
    (state_dir / "alerts.json").write_text('{"items":[]}', encoding="utf-8")
    config = MonitorConfig(
        project_root=tmp_path,
        runs_dir=runs_dir,
        state_dir=state_dir,
        latest_success_file=state_dir / "latest_success.json",
        latest_run_file=state_dir / "latest_run.json",
        lock_file=state_dir / "monitor.lock",
        worker_lock_file=state_dir / "monitor.worker.lock",
        stages=[],
    )
    service = AIDataRetrievalService(config=config)
    monkeypatch.setattr(ai_context, "ai_data_retrieval", service)

    summary = service.monitoring_summary(limit=10)
    assert [run["run_id"] for run in summary["runs"][:3]] == ["active", "new-failed", "old-success"]
    assert summary["manifest_errors"][0]["run_id"] == "broken"
    ctx = build_evidence_context(question="What is the latest completed monitoring scan?")
    monitoring = next(item for item in ctx["evidence"] if item["source"] == "monitoring_runs")
    assert monitoring["record"]["latest_run_attempt"]["run_id"] == "active"
    assert monitoring["record"]["latest_completed_run"]["run_id"] == "old-success"
    assert any("manifest file(s) could not be read" in warning for warning in ctx["warnings"])


def test_ai_chat_route_mocked_provider(monkeypatch):
    # mock provider status + generate_answer; no real network
    async def fake_generate_answer(**kwargs):
        return {"answer": "Evidence-backed answer", "provider": "groq", "model": "fake", "mode": "chat"}
    monkeypatch.setattr("app.routes.ai.generate_answer", fake_generate_answer)
    monkeypatch.setattr("app.routes.ai.rate_limiter", type("RL", (), {"check": lambda *a, **k: None})())
    client = TestClient(app)
    r = client.post("/api/ai/chat", json={"question": "Give summary", "history": []})
    assert r.status_code == 200
    body = r.json()
    assert body["answer"] == "Evidence-backed answer"
    assert body["grounded"] is True
    assert "limitations" in body


def test_ai_investigate_unknown_driver_returns_404(monkeypatch):
    monkeypatch.setattr("app.routes.ai.rate_limiter", type("RL", (), {"check": lambda *a, **k: None})())
    client = TestClient(app)
    r = client.post("/api/ai/investigate", json={"driver": "nope-does-not-exist-xyz"})
    # may be 404 when not found in evidence
    assert r.status_code in (400,404)
