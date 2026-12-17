from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.edr_correlation import correlate_edr_alerts


class FixtureStore:
    def __init__(self) -> None:
        self.frames: Dict[str, pd.DataFrame] = {
            "drivers_enriched": pd.DataFrame(
                [{"Name": "driver.sys", "SHA256": "a" * 64, "CompanyName": "Acme", "SignatureStatus": "Valid"}]
            ),
            "risk": pd.DataFrame(
                [{"Name": "driver.sys", "SHA256": "a" * 64, "RiskCategory": "HIGH", "HumanReviewRequired": "YES"}]
            ),
            "blocklist": pd.DataFrame(
                [{"Name": "driver.sys", "SHA256": "a" * 64, "RuleID": "rule-1", "AnalysisStatus": "MATCH_FOUND"}]
            ),
            "driver_level": pd.DataFrame(
                [{"Name": "driver.sys", "SHA256": "a" * 64, "CVE_ID": "CVE-2025-1234", "DriverLevelAssessment": "POTENTIAL_REQUIRES_REVIEW"}]
            ),
            "cve_evidence": pd.DataFrame(columns=["Name", "SHA256", "CVE_ID"]),
        }

    def df(self, source: str) -> pd.DataFrame:
        return self.frames[source].copy()

    def get(self, source: str) -> Any:
        return SimpleNamespace(available=source in self.frames)


def test_hash_match_correlates_local_evidence_without_claiming_causality() -> None:
    result = correlate_edr_alerts(
        [
            {
                "id": "alert-1",
                "driver_name": "driver.sys",
                "sha256": "a" * 64,
                "cve_id": "CVE-2025-1234",
            }
        ],
        data_store=FixtureStore(),
    )[0]
    correlation = result["correlation"]
    assert correlation["status"] == "MATCHED_BY_SHA256"
    assert correlation["blocklist_match"] is True
    assert correlation["risk"]["RiskCategory"] == "HIGH"
    assert correlation["cve_evidence"][0]["CVE_ID"] == "CVE-2025-1234"
    assert correlation["causality_established"] is False
    assert correlation["human_review_required"] is True


def test_name_only_and_missing_evidence_are_not_reported_as_confirmed() -> None:
    name_only = correlate_edr_alerts(
        [{"id": "alert-2", "driver_name": "driver.sys"}],
        data_store=FixtureStore(),
    )[0]["correlation"]
    missing = correlate_edr_alerts(
        [{"id": "alert-3", "title": "Suspicious activity"}],
        data_store=FixtureStore(),
    )[0]["correlation"]
    assert name_only["status"] == "POSSIBLE_NAME_MATCH_REQUIRES_REVIEW"
    assert name_only["blocklist_match"] is False
    assert name_only["causality_established"] is False
    assert missing["status"] == "INSUFFICIENT_ALERT_EVIDENCE"


def test_current_device_inventory_can_supply_a_direct_driver_hash_match() -> None:
    empty_store = FixtureStore()
    empty_store.frames["drivers_enriched"] = pd.DataFrame(columns=["Name", "SHA256"])
    result = correlate_edr_alerts(
        [{"id": "alert-4", "sha256": "b" * 64}],
        data_store=empty_store,
        device_inventory={
            "scan_status": "success",
            "drivers": [{"Name": "device.sys", "SHA256": "b" * 64}],
        },
    )[0]["correlation"]
    assert result["status"] == "MATCHED_BY_SHA256"
    assert result["driver"]["Name"] == "device.sys"
    assert result["evidence_sources_available"]["local_device_inventory"] is True
