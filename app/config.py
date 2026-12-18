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


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# Backend runtime root. Defaults to the backend folder itself so the deployed backend
# is self-contained. Can be overridden for local/agent setups.
PROJECT_ROOT = Path(os.getenv("BYOVD_PROJECT_ROOT", str(BACKEND_DIR))).resolve()

# Bundled research-engine scripts/assets shipped inside this backend repo.
# This removes runtime dependency on the original BYOVD-Research checkout.
RESEARCH_ENGINE_ROOT = Path(
    os.getenv("BYOVD_RESEARCH_ENGINE_ROOT", str(BACKEND_DIR / "app" / "research_engine"))
).resolve()

# Packaged read-only CSV snapshots for standalone/cloud deployment.
RESEARCH_DATA_DIR = Path(os.getenv("BYOVD_RESEARCH_DATA_DIR", str(BACKEND_DIR / "data" / "research"))).resolve()
_RESEARCH_LAYOUT = {
    "drivers": "metadata/output/drivers_enriched.csv",
    "drivers_enriched": "metadata/output/drivers_enriched.csv",
    "blocklist": "microsoft-blocklist/output/blocklist_results.csv",
    "nvd": "nvd-analysis/output/nvd_results.csv",
    "validated_cve": "cve-validation/output/validated_cve_results.csv",
    "applicability": "cve-validation/output/applicability_results.csv",
    "cve_evidence": "cve-validation/output/cve_evidence_results.csv",
    "driver_level": "cve-validation/output/driver_level_results.csv",
    "non_driver": "cve-validation/output/candidate_review.csv",
    "excluded_candidates": "cve-validation/output/excluded_keyword_noise.csv",
    "applicability_summary": "cve-validation/output/applicability_summary.csv",
    "duplicate_driver_cve_records": "cve-validation/output/duplicate_driver_cve_records.csv",
    "risk": "risk-assessment/output/driver_risk_assessment.csv",
    "missing_hashes": "metadata/output/drivers_enriched.csv",
}
_ENV_DATA_KEYS = {
    "drivers": "BYOVD_DRIVERS_CSV",
    "drivers_enriched": "BYOVD_DRIVERS_ENRICHED_CSV",
    "blocklist": "BYOVD_BLOCKLIST_CSV",
    "nvd": "BYOVD_NVD_CSV",
    "validated_cve": "BYOVD_VALIDATED_CVE_CSV",
    "applicability": "BYOVD_APPLICABILITY_CSV",
    "cve_evidence": "BYOVD_CVE_EVIDENCE_CSV",
    "driver_level": "BYOVD_DRIVER_LEVEL_CSV",
    "non_driver": "BYOVD_NON_DRIVER_CSV",
    "excluded_candidates": "BYOVD_CANDIDATE_REVIEW_EXCLUDED_CSV",
    "applicability_summary": "BYOVD_APPLICABILITY_SUMMARY_CSV",
    "duplicate_driver_cve_records": "BYOVD_APPLICABILITY_DUPLICATES_CSV",
    "risk": "BYOVD_RISK_CSV",
    "missing_hashes": "BYOVD_MISSING_HASHES_CSV",
}


def _resolve_data_source(key: str) -> Path:
    explicit = os.getenv(_ENV_DATA_KEYS[key])
    if explicit:
        return Path(explicit).resolve()
    project_candidate = (PROJECT_ROOT / "vulnerability-analysis" / _RESEARCH_LAYOUT[key]).resolve()
    engine_candidate = (RESEARCH_ENGINE_ROOT / "vulnerability-analysis" / _RESEARCH_LAYOUT[key]).resolve()
    packaged_candidate = (RESEARCH_DATA_DIR / _RESEARCH_LAYOUT[key]).resolve()
    for candidate in (project_candidate, engine_candidate, packaged_candidate):
        if candidate.exists():
            return candidate
    # Default to packaged path for self-contained deployments; env overrides remain supported.
    return packaged_candidate


DATA_SOURCES = {key: _resolve_data_source(key) for key in _RESEARCH_LAYOUT}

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

# Deployment / safety controls
APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
# Local Windows analysis (driver discovery / local pipeline scripts) is opt-in and never
# auto-run on cloud. Render/Linux stays read-only unless explicitly configured.
LOCAL_ANALYSIS_ENABLED = _env_bool("BYOVD_LOCAL_ANALYSIS_ENABLED", False)
# Optional read protection for sensitive endpoints (inventory/monitoring/alerts/integrations).
# Leave unset for local-dev dashboard compatibility; set in cloud deployments.
API_READ_KEY = (os.getenv("BYOVD_API_KEY") or "").strip()
# Shared secret for Windows-agent result ingestion. Required for agent submission endpoints.
AGENT_INGEST_KEY = (os.getenv("BYOVD_AGENT_TOKEN") or os.getenv("BYOVD_AGENT_API_KEY") or "").strip()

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
