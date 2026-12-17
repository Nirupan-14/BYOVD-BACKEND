from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pandas as pd
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.main import app
from app.services import report_service
from app.services.data_loader import store
from monitoring.config import MonitorConfig


client = TestClient(app)


def test_report_types_and_actual_csv_json_pdf_exports():
    types_response = client.get("/api/reports/types")
    assert types_response.status_code == 200
    assert len(types_response.json()) == 9

    payload = {"report_type": "driver_inventory"}
    report_response = client.post("/api/reports/generate", json=payload)
    assert report_response.status_code == 200
    report = report_response.json()
    assert report["metadata"]["generated_at"]
    assert report["human_review_required"] is True
    inventory = next(source for source in report["data_sources"] if source["source"] == "drivers_enriched")
    assert inventory["filename"] == "drivers_enriched.csv"
    assert inventory["row_count"] > 0
    first = report["evidence"][0]["records"][0]
    assert first["source_file"] == "drivers_enriched.csv"
    assert first["driver_identifier"]
    assert first["record"]["Name"]

    csv_response = client.post("/api/reports/export?format=csv", json=payload)
    assert csv_response.status_code == 200
    assert "text/csv" in csv_response.headers["content-type"]
    assert "drivers_enriched.csv" in csv_response.text
    assert "human_review_required" in csv_response.text
    csv_rows = list(csv.DictReader(io.StringIO(csv_response.text)))
    inventory_source = next(
        row for row in csv_rows
        if row["record_type"] == "source_metadata"
        and row["source"] == "drivers_enriched"
    )
    assert inventory_source["source_available"] == "True"
    assert inventory_source["source_row_count"] == str(inventory["row_count"])
    assert inventory_source["source_last_modified"] == inventory["last_modified"]
    first_record = report["evidence"][0]["records"][0]
    csv_first_record = [
        row for row in csv_rows
        if row["record_type"] == "evidence"
        and row["source"] == "drivers_enriched"
        and row["evidence_record_index"] == "1"
    ]
    assert {row["field"]: row["value"] for row in csv_first_record} == first_record["record"]

    json_response = client.post("/api/reports/export?format=json", json=payload)
    assert json_response.status_code == 200
    exported = json.loads(json_response.text)
    assert exported["metadata"]["report_type"] == "driver_inventory"
    assert exported["evidence"][0]["records"][0]["source_file"] == "drivers_enriched.csv"
    assert len(exported["evidence"][0]["records"]) == len(report["evidence"][0]["records"])

    pdf_response = client.post("/api/reports/export?format=pdf", json=payload)
    assert pdf_response.status_code == 200
    assert pdf_response.content.startswith(b"%PDF-")
    assert pdf_response.headers["content-type"] == "application/pdf"


def test_executive_summary_includes_all_csv_dataset_counts_and_freshness():
    report = report_service.build_report("executive_summary")
    expected_sources = {
        "drivers_enriched",
        "blocklist",
        "nvd",
        "validated_cve",
        "applicability",
        "non_driver",
        "excluded_candidates",
        "applicability_summary",
        "duplicate_driver_cve_records",
        "cve_evidence",
        "driver_level",
        "risk",
    }
    source_by_key = {source["source"]: source for source in report["data_sources"]}
    assert expected_sources.issubset(source_by_key)

    for key in expected_sources:
        state = store.get(key)
        source = source_by_key[key]
        assert report["summary"][f"dataset_rows_{key}"] == (
            state.row_count if state.available else None
        )
        assert source["last_modified"] == state.last_modified


def test_nvd_candidates_are_distinct_from_verified_driver_evidence():
    report = report_service.build_report("nvd_cve_analysis")
    evidence_by_source = {
        dataset["source"]: dataset["records"]
        for dataset in report["evidence"]
    }

    assert len(evidence_by_source["nvd"]) == store.get("nvd").row_count
    assert len(evidence_by_source["validated_cve"]) == store.get("validated_cve").row_count
    assert len(evidence_by_source["applicability"]) == store.get("applicability").row_count
    assert len(evidence_by_source["non_driver"]) == store.get("non_driver").row_count
    assert len(evidence_by_source["excluded_candidates"]) == store.get("excluded_candidates").row_count
    assert len(evidence_by_source["applicability_summary"]) == store.get("applicability_summary").row_count
    assert len(evidence_by_source["duplicate_driver_cve_records"]) == store.get("duplicate_driver_cve_records").row_count
    assert len(evidence_by_source["cve_evidence"]) == store.get("cve_evidence").row_count
    assert len(evidence_by_source["driver_level"]) == store.get("driver_level").row_count
    assert all(
        item["assessment_status"] == item["record"].get("CandidateReviewStatus")
        for item in evidence_by_source["non_driver"]
    )
    assert all(
        item["assessment_status"] == item["record"].get("CandidateReviewStatus")
        for item in evidence_by_source["excluded_candidates"]
    )
    assert all(
        item["assessment_status"] == item["record"].get("ValidationStatus")
        for item in evidence_by_source["validated_cve"]
    )
    assert all(
        item["assessment_status"] == item["record"].get("ApplicabilityStatus")
        for item in evidence_by_source["applicability"]
    )
    assert all(
        item["record"].get("ConfirmedVulnerable", "").upper() != "YES"
        for item in evidence_by_source["driver_level"]
    )
    assert report["summary"]["confirmed_driver_vulnerabilities"] == 0


def test_individual_report_lookup_by_real_sha256():
    drivers = store.df("drivers_enriched")
    sha256 = str(drivers.iloc[0].get("SHA256") or "")
    assert len(sha256) == 64
    report = report_service.build_report("driver_investigation", sha256)
    assert report["metadata"]["driver_identifier"] == sha256
    assert report["evidence"][0]["records"][0]["sha256"] == sha256.lower()


def test_individual_report_includes_each_available_stage_by_sha256():
    driver = store.df("drivers_enriched").query("Name == 'AppleSSD'").iloc[0]
    sha256 = str(driver["SHA256"]).lower()
    report = report_service.build_report("driver_investigation", sha256)
    evidence_by_source = {
        dataset["source"]: dataset["records"]
        for dataset in report["evidence"]
    }

    for source, hash_column in (
        ("drivers_enriched", "SHA256"),
        ("blocklist", "SHA256"),
        ("nvd", "DriverSHA256"),
        ("validated_cve", "DriverSHA256"),
        ("applicability", "DriverSHA256"),
        ("non_driver", "DriverSHA256"),
        ("excluded_candidates", "DriverSHA256"),
        ("cve_evidence", "DriverSHA256"),
        ("driver_level", "DriverSHA256"),
        ("risk", "SHA256"),
    ):
        frame = store.df(source)
        if hash_column not in frame.columns:
            expected_count = 0
        else:
            expected_count = int(
                (frame[hash_column].astype(str).str.strip().str.lower() == sha256).sum()
            )
        records = evidence_by_source[source]
        assert len(records) == expected_count
        assert all(item["sha256"] == sha256 for item in records)


def test_missing_and_empty_report_sources_are_explicit(monkeypatch):
    class FakeStore:
        def __init__(self, available: bool):
            self.available = available

        def get(self, _key: str):
            return SimpleNamespace(
                path=Path("drivers_enriched.csv"),
                available=self.available,
                row_count=0,
                last_modified=None,
                error=None if self.available else "File not found",
            )

        def df(self, _key: str):
            return pd.DataFrame(columns=["Name", "SHA256"])

    monkeypatch.setattr(
        report_service,
        "overview",
        lambda: {"kpis": {"total_discovered_drivers": 0}},
    )
    monkeypatch.setattr(report_service, "get_evidence_mismatches", lambda: [])
    monkeypatch.setattr(report_service, "store", FakeStore(available=False))
    missing = report_service.build_report("driver_inventory")
    assert missing["evidence"][0]["records"] == []
    assert any("unavailable" in warning.lower() for warning in missing["warnings"])
    assert missing["summary"]["total_discovered_drivers"] is None

    monkeypatch.setattr(report_service, "store", FakeStore(available=True))
    empty = report_service.build_report("driver_inventory")
    assert empty["evidence"][0]["records"] == []
    assert any("available but empty" in warning for warning in empty["warnings"])
    assert empty["summary"]["total_discovered_drivers"] == 0


def test_missing_hash_and_incomplete_evidence_limitations_are_explicit():
    missing_hash = report_service._trace_record(
        {"Name": "UnknownDriver", "SHA256": "", "RiskCategory": "INCOMPLETE_EVIDENCE"},
        "risk",
        "driver_risk_assessment.csv",
    )
    assert missing_hash["sha256"] is None
    assert any("SHA256 is unavailable" in item for item in missing_hash["evidence_limitation"])
    assert any("incomplete or unavailable" in item for item in missing_hash["evidence_limitation"])
    assert missing_hash["human_review_required"] is True


def test_pdf_contains_original_evidence_fields(monkeypatch):
    from reportlab import platypus

    captured: list[str] = []
    paragraph = platypus.Paragraph

    def capture_paragraph(text, *args, **kwargs):
        captured.append(str(text))
        return paragraph(text, *args, **kwargs)

    monkeypatch.setattr(platypus, "Paragraph", capture_paragraph)
    report = {
        "metadata": {
            "title": "Driver Evidence",
            "generated_at": "2026-12-01T00:00:00+00:00",
            "dashboard_data_source": "canonical_csv",
        },
        "summary": {},
        "data_sources": [{
            "filename": "drivers_enriched.csv",
            "available": True,
            "row_count": 1,
            "last_modified": "2026-11-30T00:00:00+00:00",
        }],
        "evidence": [{
            "source": "drivers_enriched",
            "filename": "drivers_enriched.csv",
            "records": [{
                "source_file": "drivers_enriched.csv",
                "driver_identifier": "a" * 64,
                "driver_name": "AppleSSD",
                "sha256": "a" * 64,
                "cve_id": None,
                "assessment_status": "not stated",
                "evidence_limitation": [],
                "human_review_required": True,
                "record": {
                    "OriginalFilename": "AppleSSD.sys",
                    "SignatureStatus": "Valid",
                },
            }],
        }],
        "discrepancies": [],
        "warnings": [],
        "limitations": [],
    }

    pdf = report_service.report_pdf(report)
    assert pdf.startswith(b"%PDF-")
    assert any("AppleSSD.sys" in text for text in captured)
    assert any("SignatureStatus" in text for text in captured)
    assert any("2026-11-30T00:00:00+00:00" in text for text in captured)


def test_incomplete_monitoring_outputs_are_not_treated_as_complete(tmp_path: Path):
    runs_dir = tmp_path / "monitoring" / "runs"
    state_dir = tmp_path / "monitoring" / "state"
    run_id = "partial-run"
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": run_id,
        "status": "partial",
        "started_at": "2026-01-01T00:00:00+00:00",
        "platform": "win32",
        "summary": {"success": 2, "skipped": 8},
        "stages": [{"name": "driver_discovery", "status": "success"}],
    }), encoding="utf-8")
    config = MonitorConfig(
        project_root=tmp_path,
        runs_dir=runs_dir,
        state_dir=state_dir,
        latest_success_file=state_dir / "latest_success.json",
        latest_run_file=state_dir / "latest_run.json",
        lock_file=state_dir / "monitor.lock",
        platform="win32",
    )

    source, records, warnings = report_service._manifest_records(config)
    assert source["row_count"] == 1
    assert records[0]["assessment_status"] == "partial"
    assert records[0]["record"]["OutputIncluded"] is False
    assert warnings
