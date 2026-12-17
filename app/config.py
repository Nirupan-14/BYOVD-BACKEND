from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except Exception:  # pragma: no cover - optional dependency during partial setups
    def load_dotenv(*args, **kwargs):
        return False


BACKEND_DIR = Path(__file__).resolve().parents[1]

# Load backend/.env if present (keeps secrets out of source code).
load_dotenv(BACKEND_DIR / ".env")

PROJECT_ROOT = Path(os.getenv("BYOVD_PROJECT_ROOT", BACKEND_DIR.parent)).resolve()

DATA_SOURCES = {
    "drivers": Path(os.getenv("BYOVD_DRIVERS_CSV", PROJECT_ROOT / "vulnerability-analysis/metadata/output/drivers_enriched.csv")),
    "drivers_enriched": Path(os.getenv("BYOVD_DRIVERS_ENRICHED_CSV", PROJECT_ROOT / "vulnerability-analysis/metadata/output/drivers_enriched.csv")),
    "blocklist": Path(os.getenv("BYOVD_BLOCKLIST_CSV", PROJECT_ROOT / "vulnerability-analysis/microsoft-blocklist/output/blocklist_results.csv")),
    "nvd": Path(os.getenv("BYOVD_NVD_CSV", PROJECT_ROOT / "vulnerability-analysis/nvd-analysis/output/nvd_results.csv")),
    "validated_cve": Path(os.getenv("BYOVD_VALIDATED_CVE_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/validated_cve_results.csv")),
    "applicability": Path(os.getenv("BYOVD_APPLICABILITY_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/applicability_results.csv")),
    "cve_evidence": Path(os.getenv("BYOVD_CVE_EVIDENCE_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/cve_evidence_results.csv")),
    "driver_level": Path(os.getenv("BYOVD_DRIVER_LEVEL_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/driver_level_results.csv")),
    "non_driver": Path(os.getenv("BYOVD_NON_DRIVER_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/candidate_review.csv")),
    "excluded_candidates": Path(os.getenv("BYOVD_CANDIDATE_REVIEW_EXCLUDED_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/excluded_keyword_noise.csv")),
    "applicability_summary": Path(os.getenv("BYOVD_APPLICABILITY_SUMMARY_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/applicability_summary.csv")),
    "duplicate_driver_cve_records": Path(os.getenv("BYOVD_APPLICABILITY_DUPLICATES_CSV", PROJECT_ROOT / "vulnerability-analysis/cve-validation/output/duplicate_driver_cve_records.csv")),
    "risk": Path(os.getenv("BYOVD_RISK_CSV", PROJECT_ROOT / "vulnerability-analysis/risk-assessment/output/driver_risk_assessment.csv")),
    # Missing-hash records are derived from the driver inventory (no separate generated CSV required).
    "missing_hashes": Path(os.getenv("BYOVD_MISSING_HASHES_CSV", PROJECT_ROOT / "vulnerability-analysis/metadata/output/drivers_enriched.csv")),
}

# Human-readable names shown in API status responses
SOURCE_LABELS = {
    "drivers": "Driver Inventory",
    "drivers_enriched": "Driver Inventory (Enriched)",
    "blocklist": "Blocklist Results",
    "nvd": "NVD CVE Results",
    "validated_cve": "Validated CVE Results",
    "applicability": "CVE Applicability",
    "cve_evidence": "CVE Evidence Results",
    "driver_level": "Driver-Level Evidence",
    "non_driver": "Retained CVE Candidate Review",
    "excluded_candidates": "Excluded CVE Candidates",
    "applicability_summary": "CVE Applicability Summary",
    "duplicate_driver_cve_records": "Duplicate Driver-CVE Records",
    "risk": "Risk Assessment",
    "missing_hashes": "Missing Hashes",
}

CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if o.strip()]

# AI assistant (Groq / OpenAI-compatible). Key is read from environment only.
AI_PROVIDER = os.getenv("AI_PROVIDER", "groq").strip().lower()
AI_BASE_URL = os.getenv("AI_BASE_URL", "https://api.groq.com/openai/v1").strip().rstrip("/")
# Support both names; never expose this value to frontend.
AI_API_KEY = (os.getenv("AI_API_KEY") or os.getenv("GROQ_API_KEY") or "").strip()
AI_MODEL = os.getenv("AI_MODEL", "openai/gpt-oss-120b").strip()
AI_TIMEOUT_SECONDS = float(os.getenv("AI_TIMEOUT_SECONDS") or os.getenv("AI_TIMEOUT") or "60")
AI_MAX_QUESTION_CHARS = int(os.getenv("AI_MAX_QUESTION_CHARS", "4000"))
AI_RATE_LIMIT_PER_MINUTE = int(os.getenv("AI_RATE_LIMIT_PER_MINUTE", "20"))


# Backward-compatible aliases used by services/routes/tests
AI_TIMEOUT = AI_TIMEOUT_SECONDS
SOURCE_META = {k: (SOURCE_LABELS.get(k, k), "csv") for k, v in DATA_SOURCES.items()}
