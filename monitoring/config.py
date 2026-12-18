from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List


BACKEND_DIR = Path(__file__).resolve().parents[1]
# Backend is the self-contained runtime root.
PROJECT_ROOT = Path(os.getenv("BYOVD_PROJECT_ROOT", str(BACKEND_DIR))).resolve()
# Bundled research engine scripts/assets (copied into backend).
RESEARCH_ENGINE_ROOT = Path(
    os.getenv("BYOVD_RESEARCH_ENGINE_ROOT", str(BACKEND_DIR / "app" / "research_engine"))
).resolve()
# Monitoring runtime state is backend-local by default (self-contained deploys).
# Point BYOVD_MONITORING_DIR to an external path only for explicit local/agent setups.
MONITORING_DIR = Path(os.getenv("BYOVD_MONITORING_DIR", str(BACKEND_DIR / "monitoring"))).resolve()
RUNS_DIR = MONITORING_DIR / "runs"
STATE_DIR = MONITORING_DIR / "state"
LATEST_SUCCESS_FILE = STATE_DIR / "latest_success.json"
LATEST_RUN_FILE = STATE_DIR / "latest_run.json"
LOCK_FILE = STATE_DIR / "monitor.lock"
WORKER_LOCK_FILE = STATE_DIR / "monitor.worker.lock"
DEFAULT_INTERVAL_SECONDS = 300
DEFAULT_STAGE_TIMEOUT_SECONDS = 1800


@dataclass(frozen=True)
class StageDefinition:
    name: str
    script: Path
    windows_only: bool = False
    timeout_seconds: int = DEFAULT_STAGE_TIMEOUT_SECONDS
    description: str = ""


def default_stages(engine_root: Path = RESEARCH_ENGINE_ROOT) -> List[StageDefinition]:
    """Canonical pipeline order (reuses existing scripts; no duplicates)."""
    return [
        StageDefinition(
            name="driver_discovery",
            script=engine_root / "driver-discovery" / "main.py",
            windows_only=True,
            description="Discover Windows system drivers and export driver inventory CSV.",
        ),
        StageDefinition(
            name="metadata_collection",
            script=engine_root / "vulnerability-analysis" / "metadata" / "metadata_collector.py",
            windows_only=True,
            description="Collect SHA256/signature/file metadata for discovered drivers.",
        ),
        StageDefinition(
            name="microsoft_blocklist",
            script=engine_root / "vulnerability-analysis" / "microsoft-blocklist" / "blocklist_analyzer.py",
            windows_only=False,
            description="Compare driver hashes against Microsoft vulnerable driver blocklist policy.",
        ),
        StageDefinition(
            name="nvd_analysis",
            script=engine_root / "vulnerability-analysis" / "nvd-analysis" / "nvd_analyzer.py",
            windows_only=False,
            description="Query NVD for potential CVE matches (keyword-based, read-only).",
        ),
        StageDefinition(
            name="cve_validation",
            script=engine_root / "vulnerability-analysis" / "cve-validation" / "cve_validator.py",
            windows_only=False,
            description="Validate/normalize CVE records.",
        ),
        StageDefinition(
            name="applicability_analysis",
            script=engine_root / "vulnerability-analysis" / "cve-validation" / "applicability_analyzer.py",
            windows_only=False,
            description="Assess CVE applicability signals and evidence.",
        ),
        StageDefinition(
            name="candidate_review",
            script=engine_root / "vulnerability-analysis" / "cve-validation" / "candidate_review.py",
            windows_only=False,
            description="Filter/triage candidate CVE-driver records for review.",
        ),
        StageDefinition(
            name="cve_evidence_verification",
            script=engine_root / "vulnerability-analysis" / "cve-validation" / "cve_evidence_verifier.py",
            windows_only=False,
            description="Verify NVD/CVE evidence for candidate records.",
        ),
        StageDefinition(
            name="driver_level_verification",
            script=engine_root / "vulnerability-analysis" / "cve-validation" / "driver_level_verifier.py",
            windows_only=False,
            description="Produce driver-level CVE evidence results.",
        ),
        StageDefinition(
            name="risk_assessment",
            script=engine_root / "vulnerability-analysis" / "risk-assessment" / "risk_engine.py",
            windows_only=False,
            description="Compute evidence-based risk prioritisation output.",
        ),
    ]


@dataclass
class MonitorConfig:
    project_root: Path = PROJECT_ROOT
    runs_dir: Path = RUNS_DIR
    state_dir: Path = STATE_DIR
    latest_success_file: Path = LATEST_SUCCESS_FILE
    latest_run_file: Path = LATEST_RUN_FILE
    lock_file: Path = LOCK_FILE
    worker_lock_file: Path | None = None
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS
    stop_on_failure: bool = True
    autostart_enabled: bool = False
    python_executable: str = sys.executable
    platform: str = sys.platform
    stages: List[StageDefinition] = field(default_factory=default_stages)

    def __post_init__(self) -> None:
        if self.worker_lock_file is None:
            self.worker_lock_file = self.state_dir / "monitor.worker.lock"

    @classmethod
    def from_env(cls) -> "MonitorConfig":
        project_root = Path(os.getenv("BYOVD_PROJECT_ROOT", str(PROJECT_ROOT))).resolve()
        engine_root = Path(os.getenv("BYOVD_RESEARCH_ENGINE_ROOT", str(RESEARCH_ENGINE_ROOT))).resolve()
        monitoring_dir = Path(os.getenv("BYOVD_MONITORING_DIR", str(MONITORING_DIR))).resolve()
        state_dir = monitoring_dir / "state"
        interval = int(os.getenv("BYOVD_MONITOR_INTERVAL_SECONDS", str(DEFAULT_INTERVAL_SECONDS)))
        stop_on_failure = os.getenv("BYOVD_MONITOR_STOP_ON_FAILURE", "true").strip().lower() not in {"0", "false", "no"}
        autostart_enabled = os.getenv("BYOVD_MONITOR_AUTOSTART", "false").strip().lower() in {"1", "true", "yes", "on"}
        return cls(
            project_root=project_root,
            runs_dir=monitoring_dir / "runs",
            state_dir=state_dir,
            latest_success_file=state_dir / "latest_success.json",
            latest_run_file=state_dir / "latest_run.json",
            lock_file=state_dir / "monitor.lock",
            worker_lock_file=state_dir / "monitor.worker.lock",
            interval_seconds=max(10, interval),
            stop_on_failure=stop_on_failure,
            autostart_enabled=autostart_enabled,
            python_executable=sys.executable,
            platform=sys.platform,
            stages=default_stages(engine_root),
        )

    def ensure_dirs(self) -> None:
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def stage_env(self, run_dir: Path) -> Dict[str, str]:
        # Phase 1: pass run context to scripts without requiring script changes.
        # Existing scripts keep their canonical default paths.
        return {
            "BYOVD_PROJECT_ROOT": str(self.project_root),
            "BYOVD_MONITOR_RUN_DIR": str(run_dir),
            "BYOVD_MONITOR_RUN_LOGS_DIR": str(run_dir / "logs"),
            "PYTHONUNBUFFERED": "1",
        }
