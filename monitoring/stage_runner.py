from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from .config import MonitorConfig


# Output filenames (kept stable so existing scripts/formats stay compatible)
DRIVERS_CSV = "drivers.csv"
DRIVERS_ENRICHED_CSV = "drivers_enriched.csv"
BLOCKLIST_CSV = "blocklist_results.csv"
NVD_CSV = "nvd_results.csv"
VALIDATED_CVE_CSV = "validated_cve_results.csv"
APPLICABILITY_CSV = "applicability_results.csv"
APPLICABILITY_SUMMARY_CSV = "applicability_summary.csv"
DUPLICATE_CVE_CSV = "duplicate_driver_cve_records.csv"
CANDIDATE_REVIEW_CSV = "candidate_review.csv"
EXCLUDED_NOISE_CSV = "excluded_keyword_noise.csv"
CVE_EVIDENCE_CSV = "cve_evidence_results.csv"
DRIVER_LEVEL_CSV = "driver_level_results.csv"
RISK_ASSESSMENT_CSV = "driver_risk_assessment.csv"


def run_paths(run_dir: Path) -> Dict[str, Path]:
    return {
        "run_dir": run_dir,
        "input_dir": run_dir / "input",
        "output_dir": run_dir / "output",
        "logs_dir": run_dir / "logs",
    }


def ensure_run_layout(run_dir: Path) -> Dict[str, Path]:
    paths = run_paths(run_dir)
    for k in ["input_dir", "output_dir", "logs_dir"]:
        paths[k].mkdir(parents=True, exist_ok=True)
    return paths


def canonical_cache_dirs(project_root: Path) -> Dict[str, Path]:
    # Preserve existing caches (do not isolate or clear).
    return {
        "nvd_cache": project_root / "vulnerability-analysis" / "nvd-analysis" / "cache",
        "evidence_cache": project_root / "vulnerability-analysis" / "cve-validation" / "cache" / "nvd_cve_records",
    }


def stage_env_for(config: MonitorConfig, stage_name: str, run_dir: Path) -> Dict[str, str]:
    """Build env for a stage.

    Uses existing scripts only. Per-run outputs go to monitoring/runs/<id>/output.
    NVD caches remain canonical to preserve cache/rate-limit behavior.
    """
    paths = ensure_run_layout(run_dir)
    out = paths["output_dir"]
    logs = paths["logs_dir"]
    caches = canonical_cache_dirs(config.project_root)
    pr = config.project_root

    env = {
        "BYOVD_PROJECT_ROOT": str(pr),
        "BYOVD_MONITOR_RUN_DIR": str(run_dir),
        "BYOVD_MONITOR_RUN_OUTPUT_DIR": str(out),
        "BYOVD_MONITOR_RUN_LOGS_DIR": str(logs),
        "PYTHONUNBUFFERED": "1",
    }

    # Per-stage wiring (explicit previous-stage outputs)
    if stage_name == "driver_discovery":
        env.update({
            "BYOVD_DRIVERS_OUTPUT_CSV": str(out / DRIVERS_CSV),
            "BYOVD_DISCOVERY_LOG_FILE": str(logs / "driver_discovery.log"),
        })
        return env

    if stage_name == "metadata_collection":
        env.update({
            "BYOVD_DRIVERS_INPUT_CSV": str(out / DRIVERS_CSV),
            "BYOVD_DRIVERS_ENRICHED_OUTPUT_CSV": str(out / DRIVERS_ENRICHED_CSV),
            "BYOVD_METADATA_LOG_FILE": str(logs / "metadata_collection.log"),
        })
        return env

    if stage_name == "microsoft_blocklist":
        env.update({
            "BYOVD_BLOCKLIST_INPUT_CSV": str(out / DRIVERS_ENRICHED_CSV),
            "BYOVD_BLOCKLIST_POLICY_XML": str(pr / "vulnerability-analysis" / "microsoft-blocklist" / "source" / "DriverPolicy_Enforced.xml"),
            "BYOVD_BLOCKLIST_OUTPUT_CSV": str(out / BLOCKLIST_CSV),
            "BYOVD_BLOCKLIST_LOG_FILE": str(logs / "blocklist_analysis.log"),
        })
        return env

    if stage_name == "nvd_analysis":
        env.update({
            "BYOVD_NVD_INPUT_CSV": str(out / DRIVERS_ENRICHED_CSV),
            "BYOVD_NVD_OUTPUT_CSV": str(out / NVD_CSV),
            "BYOVD_NVD_CACHE_DIR": str(caches["nvd_cache"]),  # preserve existing cache
            "BYOVD_NVD_LOG_FILE": str(logs / "nvd_analysis.log"),
        })
        return env

    if stage_name == "cve_validation":
        env.update({
            "BYOVD_CVE_VALIDATION_INPUT_CSV": str(out / NVD_CSV),
            "BYOVD_CVE_VALIDATION_OUTPUT_CSV": str(out / VALIDATED_CVE_CSV),
            "BYOVD_CVE_VALIDATION_LOG_FILE": str(logs / "cve_validation.log"),
        })
        return env

    if stage_name == "applicability_analysis":
        env.update({
            "BYOVD_APPLICABILITY_INPUT_CSV": str(out / VALIDATED_CVE_CSV),
            "BYOVD_APPLICABILITY_OUTPUT_CSV": str(out / APPLICABILITY_CSV),
            "BYOVD_APPLICABILITY_SUMMARY_CSV": str(out / APPLICABILITY_SUMMARY_CSV),
            "BYOVD_APPLICABILITY_DUPLICATES_CSV": str(out / DUPLICATE_CVE_CSV),
            "BYOVD_APPLICABILITY_LOG_FILE": str(logs / "applicability_analysis.log"),
        })
        return env

    if stage_name == "candidate_review":
        env.update({
            "BYOVD_CANDIDATE_REVIEW_INPUT_CSV": str(out / APPLICABILITY_CSV),
            "BYOVD_CANDIDATE_REVIEW_OUTPUT_CSV": str(out / CANDIDATE_REVIEW_CSV),
            "BYOVD_CANDIDATE_REVIEW_EXCLUDED_CSV": str(out / EXCLUDED_NOISE_CSV),
            "BYOVD_CANDIDATE_REVIEW_LOG_FILE": str(logs / "candidate_review.log"),
        })
        return env

    if stage_name == "cve_evidence_verification":
        env.update({
            "BYOVD_CVE_EVIDENCE_INPUT_CSV": str(out / CANDIDATE_REVIEW_CSV),
            "BYOVD_CVE_EVIDENCE_OUTPUT_CSV": str(out / CVE_EVIDENCE_CSV),
            "BYOVD_CVE_EVIDENCE_CACHE_DIR": str(caches["evidence_cache"]),  # preserve existing cache
            "BYOVD_CVE_EVIDENCE_LOG_FILE": str(logs / "cve_evidence_verification.log"),
        })
        return env

    if stage_name == "driver_level_verification":
        env.update({
            "BYOVD_DRIVER_LEVEL_INPUT_CSV": str(out / CVE_EVIDENCE_CSV),
            "BYOVD_DRIVER_LEVEL_OUTPUT_CSV": str(out / DRIVER_LEVEL_CSV),
            "BYOVD_DRIVER_LEVEL_LOG_FILE": str(logs / "driver_level_verification.log"),
        })
        return env

    if stage_name == "risk_assessment":
        env.update({
            "BYOVD_RISK_METADATA_INPUT_CSV": str(out / DRIVERS_ENRICHED_CSV),
            "BYOVD_RISK_BLOCKLIST_INPUT_CSV": str(out / BLOCKLIST_CSV),
            "BYOVD_RISK_CVE_INPUT_CSV": str(out / DRIVER_LEVEL_CSV),
            "BYOVD_RISK_OUTPUT_CSV": str(out / RISK_ASSESSMENT_CSV),
            "BYOVD_RISK_LOG_FILE": str(logs / "risk_assessment.log"),
        })
        return env

    raise ValueError(f"Unknown monitoring stage: {stage_name}")



def stage_command_and_env(config: MonitorConfig, stage_name: str, run_dir: Path) -> tuple[List[str], Dict[str, str]]:
    """Return (command, env) for a known stage using existing script paths."""
    script_map = {
        "driver_discovery": config.project_root / "driver-discovery" / "main.py",
        "metadata_collection": config.project_root / "vulnerability-analysis" / "metadata" / "metadata_collector.py",
        "microsoft_blocklist": config.project_root / "vulnerability-analysis" / "microsoft-blocklist" / "blocklist_analyzer.py",
        "nvd_analysis": config.project_root / "vulnerability-analysis" / "nvd-analysis" / "nvd_analyzer.py",
        "cve_validation": config.project_root / "vulnerability-analysis" / "cve-validation" / "cve_validator.py",
        "applicability_analysis": config.project_root / "vulnerability-analysis" / "cve-validation" / "applicability_analyzer.py",
        "candidate_review": config.project_root / "vulnerability-analysis" / "cve-validation" / "candidate_review.py",
        "cve_evidence_verification": config.project_root / "vulnerability-analysis" / "cve-validation" / "cve_evidence_verifier.py",
        "driver_level_verification": config.project_root / "vulnerability-analysis" / "cve-validation" / "driver_level_verifier.py",
        "risk_assessment": config.project_root / "vulnerability-analysis" / "risk-assessment" / "risk_engine.py",
    }
    if stage_name not in script_map:
        raise ValueError(f"Unknown monitoring stage: {stage_name}")
    return [config.python_executable, str(script_map[stage_name])], stage_env_for(config, stage_name, run_dir)
