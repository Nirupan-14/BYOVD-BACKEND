import os
import sys
import unittest
from pathlib import Path

import pandas as pd

# Ensure backend package is importable
ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))
os.environ.setdefault("BYOVD_PROJECT_ROOT", str(ROOT))

from app.services.analytics import get_driver, get_evidence_mismatches, list_risk, overview  # noqa: E402
from app.services.data_loader import store  # noqa: E402


class TestDataIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        store.refresh()

    def test_applessed_risk_row_preserved(self):
        # Uses real risk CSV; must not be altered by dashboard layer.
        risk = store.df("risk")
        row = risk[risk["Name"].astype(str).str.strip() == "AppleSSD"].iloc[0].to_dict()
        self.assertEqual(row.get("SHA256"), "8097bba0ab20b5eccbd02def237a0b36e845ee8f50c684d72148a89bdba34a7a")
        self.assertEqual(row.get("CVEIDs"), "CVE-2014-1253 ; CVE-2021-30675")
        self.assertEqual(str(row.get("CVERecordsFound")), "2")
        self.assertEqual(str(row.get("UniqueCVECount")), "2")
        self.assertEqual(row.get("DriverLevelCVEAssessment"), "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW")
        self.assertEqual(row.get("RiskCategory"), "MEDIUM_INVESTIGATION_PRIORITY")
        self.assertEqual(row.get("HumanReviewRequired"), "YES")
        self.assertEqual(row.get("ConfirmedVulnerable"), "NO")

    def test_applessed_api_driver_detail_links_evidence(self):
        detail = get_driver("AppleSSD")
        self.assertIsNotNone(detail)
        risk = detail["risk"]
        self.assertEqual(risk.get("CVEIDs"), "CVE-2014-1253 ; CVE-2021-30675")
        self.assertEqual(str(risk.get("CVERecordsFound")), "2")
        self.assertEqual(risk.get("DriverLevelCVEAssessment"), "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW")
        self.assertEqual(risk.get("RiskCategory"), "MEDIUM_INVESTIGATION_PRIORITY")
        self.assertEqual(risk.get("HumanReviewRequired"), "YES")
        self.assertEqual(risk.get("ConfirmedVulnerable"), "NO")
        # Evidence must be present and remain unconfirmed/manual-review.
        self.assertEqual(len(detail["evidence_records"]), 2)
        by_cve = {r.get("CVE_ID"): r for r in detail["evidence_records"]}
        self.assertEqual(set(by_cve.keys()), {"CVE-2014-1253", "CVE-2021-30675"})
        self.assertEqual(by_cve["CVE-2014-1253"].get("ConfirmedVulnerable"), "NO")
        self.assertEqual(by_cve["CVE-2014-1253"].get("HumanReviewRequired"), "YES")
        self.assertIn("AppleMNT.sys", by_cve["CVE-2014-1253"].get("CVEReferencedDriverFiles", ""))
        self.assertEqual(by_cve["CVE-2021-30675"].get("ConfirmedVulnerable"), "NO")
        self.assertEqual(by_cve["CVE-2021-30675"].get("HumanReviewRequired"), "YES")
        self.assertFalse(any(
            item.get("driver_name", "").lower() == "applessd"
            for item in get_evidence_mismatches()
        ))

    def test_driver_and_risk_linkage_never_crosses_different_sha256(self):
        from unittest.mock import patch
        from app.services import analytics

        driver_hash = "a" * 64
        risk_hash = "b" * 64
        frames = {
            "drivers_enriched": pd.DataFrame([{"Name": "SameDriver", "SHA256": driver_hash}]),
            "blocklist": pd.DataFrame(columns=["Name", "SHA256"]),
            "nvd": pd.DataFrame(columns=["DriverName", "DriverSHA256", "CVE_ID"]),
            "validated_cve": pd.DataFrame(columns=["DriverName", "DriverSHA256", "CVE_ID"]),
            "applicability": pd.DataFrame(columns=["DriverName", "DriverSHA256", "CVE_ID"]),
            "non_driver": pd.DataFrame(columns=["DriverName", "DriverSHA256", "CVE_ID"]),
            "excluded_candidates": pd.DataFrame(columns=["DriverName", "DriverSHA256", "CVE_ID"]),
            "cve_evidence": pd.DataFrame(columns=["DriverName", "DriverSHA256", "CVE_ID"]),
            "driver_level": pd.DataFrame([{
                "DriverName": "SameDriver",
                "DriverSHA256": driver_hash,
                "CVE_ID": "CVE-2024-1000",
                "DriverLevelAssessment": "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED",
            }]),
            "risk": pd.DataFrame([{
                "Name": "SameDriver",
                "SHA256": risk_hash,
                "CVEIDs": "CVE-2024-1000",
                "CVERecordsFound": "1",
                "DriverLevelCVEAssessment": "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW",
            }]),
        }

        class FakeStore:
            def df(self, key):
                return frames[key].copy()

        with patch.object(analytics, "store", FakeStore()):
            detail = get_driver(driver_hash)
            self.assertIsNotNone(detail)
            self.assertIsNone(detail["risk"])
            self.assertEqual(len(detail["evidence_records"]), 1)
            self.assertTrue(any(
                warning["code"] == "EVIDENCE_LINK_SHA256_MISMATCH"
                for warning in detail["warnings"]
            ))
            mismatches = get_evidence_mismatches()
            self.assertEqual(len(mismatches), 1)
            self.assertEqual(mismatches[0]["risk_assessment"], "SHA256_MISMATCH")
            self.assertEqual(mismatches[0]["risk_sha256_values"], [risk_hash])

    def test_applessed_risk_list_preserves_source_values(self):
        res = list_risk(q="AppleSSD", page_size=10)
        items = [r for r in res["items"] if r.get("Name") == "AppleSSD"]
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item.get("RiskCategory"), "MEDIUM_INVESTIGATION_PRIORITY")
        self.assertEqual(item.get("CVEIDs"), "CVE-2014-1253 ; CVE-2021-30675")
        self.assertEqual(str(item.get("CVERecordsFound")), "2")
        self.assertEqual(item.get("DriverLevelCVEAssessment"), "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW")
        self.assertEqual(item.get("HumanReviewRequired"), "YES")
        self.assertEqual(item.get("ConfirmedVulnerable"), "NO")

    def test_overview_counts_incomplete_evidence_from_risk_category(self):
        ov = overview()
        k = ov["kpis"]
        self.assertEqual(k["total_discovered_drivers"], 437)
        self.assertEqual(k["drivers_requiring_manual_review"], 437)
        self.assertEqual(k["drivers_with_incomplete_evidence"], 5)

    def test_overview_reports_real_risk_blocklist_and_cve_pipeline_counts(self):
        ov = overview()
        self.assertEqual(ov["kpis"]["nvd_candidate_records"], 2067)
        self.assertEqual(ov["kpis"]["cve_evidence_records"], 2)
        self.assertEqual(ov["kpis"]["driver_level_evidence_records"], 2)
        self.assertEqual(ov["kpis"]["drivers_requiring_investigation"], 6)

        risk = {item["name"]: item["value"] for item in ov["risk_distribution"]["categories"]}
        self.assertEqual(risk["Critical investigation priority"], 0)
        self.assertEqual(risk["High investigation priority"], 0)
        self.assertEqual(risk["Medium investigation priority"], 1)
        self.assertEqual(risk["Low investigation priority"], 0)
        self.assertEqual(risk["Incomplete evidence"], 5)
        self.assertEqual(risk["No direct risk signal found"], 431)

        blocklist = ov["blocklist_overview"]
        self.assertEqual(blocklist["drivers_analyzed"], 437)
        self.assertEqual(blocklist["potential_hash_matches"], 0)
        self.assertEqual(blocklist["no_match_records"], 432)
        self.assertEqual(blocklist["missing_or_invalid_hashes"], 5)
        self.assertFalse(blocklist["hash_rules_available"])

        pipeline = ov["cve_pipeline"]
        self.assertEqual(pipeline["reconciliation"]["status"], "reconciled")
        stages = {stage["key"]: stage for stage in pipeline["stages"]}
        self.assertEqual(stages["nvd_candidates"]["record_count"], 2067)
        self.assertEqual(stages["validated_records"]["record_count"], 2493)
        self.assertEqual(stages["applicability_records"]["record_count"], 2493)
        self.assertEqual(stages["retained_candidates"]["record_count"], 2)
        self.assertEqual(stages["excluded_candidates"]["record_count"], 2491)
        self.assertEqual(stages["cve_evidence"]["record_count"], 2)
        self.assertEqual(stages["driver_level_evidence"]["record_count"], 2)
        self.assertEqual(stages["duplicate_driver_cve_records"]["record_count"], 0)
        self.assertFalse(stages["non_driver_cves"]["available"])
        self.assertEqual(stages["non_driver_cves"]["record_count"], None)

    def test_overview_source_metadata_includes_filename_and_execution_time_state(self):
        ov = overview()
        sources = {source["key"]: source for source in ov["data_sources"]}
        self.assertEqual(sources["nvd"]["filename"], "nvd_results.csv")
        self.assertTrue(sources["nvd"]["available"])
        self.assertIsNotNone(sources["nvd"]["last_modified"])
        self.assertFalse(sources["nvd"]["stale"])
        self.assertIsNone(sources["nvd"]["analysis_executed_at"])

    def test_five_incomplete_evidence_drivers_present(self):
        res = list_risk(category="INCOMPLETE_EVIDENCE", page_size=20)
        self.assertEqual(res["total"], 5)
        names = {r.get("Name") for r in res["items"]}
        self.assertEqual(names, {"Acx01000", "spaceparser", "UCPD", "UnionFS", "WdmCompanionFilter"})
        for r in res["items"]:
            self.assertEqual(r.get("RiskCategory"), "INCOMPLETE_EVIDENCE")
            self.assertEqual(r.get("BlocklistAssessment"), "BLOCKLIST_HASH_UNAVAILABLE")
            self.assertEqual(r.get("DriverLevelCVEAssessment"), "NO_CVE_RECORD")
            self.assertEqual(r.get("HumanReviewRequired"), "YES")
            self.assertEqual(r.get("ConfirmedVulnerable"), "NO")


if __name__ == "__main__":
    unittest.main()
