from __future__ import annotations

import csv
import json
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List, Optional, Tuple

from app.config import DATA_SOURCES
from app.services.comparison_service import (
    NAME_FIELDS,
    _first_value,
    _preferred_hash,
    _safe_read_csv,
    _schema_error,
)
from app.services.data_loader import DataStore, store
from monitoring.config import MonitorConfig
from monitoring.monitor_engine import run_lock_is_active
from monitoring.stage_runner import (
    APPLICABILITY_CSV,
    APPLICABILITY_SUMMARY_CSV,
    BLOCKLIST_CSV,
    CANDIDATE_REVIEW_CSV,
    CVE_EVIDENCE_CSV,
    DRIVER_LEVEL_CSV,
    DRIVERS_CSV,
    DRIVERS_ENRICHED_CSV,
    DUPLICATE_CVE_CSV,
    EXCLUDED_NOISE_CSV,
    NVD_CSV,
    RISK_ASSESSMENT_CSV,
    VALIDATED_CVE_CSV,
)
from app.services.monitor_service import MonitoringWorkerLock, monitor_service


RUN_OUTPUTS = {
    "drivers": DRIVERS_ENRICHED_CSV,
    "drivers_enriched": DRIVERS_ENRICHED_CSV,
    "blocklist": BLOCKLIST_CSV,
    "nvd": NVD_CSV,
    "validated_cve": VALIDATED_CVE_CSV,
    "applicability": APPLICABILITY_CSV,
    "cve_evidence": CVE_EVIDENCE_CSV,
    "driver_level": DRIVER_LEVEL_CSV,
    "non_driver": CANDIDATE_REVIEW_CSV,
    "excluded_candidates": EXCLUDED_NOISE_CSV,
    "applicability_summary": APPLICABILITY_SUMMARY_CSV,
    "duplicate_driver_cve_records": DUPLICATE_CVE_CSV,
    "risk": RISK_ASSESSMENT_CSV,
    "missing_hashes": DRIVERS_ENRICHED_CSV,
}

ALL_RUN_OUTPUTS = (
    DRIVERS_CSV,
    DRIVERS_ENRICHED_CSV,
    BLOCKLIST_CSV,
    NVD_CSV,
    VALIDATED_CVE_CSV,
    APPLICABILITY_CSV,
    APPLICABILITY_SUMMARY_CSV,
    DUPLICATE_CVE_CSV,
    CANDIDATE_REVIEW_CSV,
    EXCLUDED_NOISE_CSV,
    CVE_EVIDENCE_CSV,
    DRIVER_LEVEL_CSV,
    RISK_ASSESSMENT_CSV,
)

REQUIRED_STAGES = (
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


def _signature(path: Path) -> Optional[Tuple[int, int]]:
    try:
        stat = path.stat()
        return stat.st_mtime_ns, stat.st_size
    except OSError:
        return None


def _read_manifest(path: Path) -> Optional[Dict[str, Any]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _metadata(manifest: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not manifest:
        return None
    return {
        "run_id": manifest.get("run_id"),
        "scan_time": manifest.get("ended_at") or manifest.get("started_at") or manifest.get("created_at"),
        "platform": manifest.get("platform"),
        "status": manifest.get("status", "unknown"),
    }


class DashboardDataService:
    """Selects a complete isolated monitoring run without replacing canonical CSVs."""

    def __init__(self, data_store: DataStore, config: MonitorConfig):
        self.store = data_store
        self.config = config
        self._lock = RLock()
        self._success_signature: Optional[Tuple[int, int]] = None
        self._latest_signature: Optional[Tuple[int, int]] = None
        self._dashboard_run: Optional[Dict[str, Any]] = self.store.monitoring_run
        self._latest_run: Optional[Dict[str, Any]] = None
        self._selection_message: Optional[str] = None
        self.refresh()

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "dashboard_run": dict(self._dashboard_run) if self._dashboard_run else None,
                "latest_run": dict(self._latest_run) if self._latest_run else None,
                "source": "monitoring" if self._dashboard_run else "canonical",
                "message": self._selection_message,
            }

    def refresh_if_changed(self) -> Dict[str, Any]:
        success_signature = _signature(self.config.latest_success_file)
        latest_signature = _signature(self.config.latest_run_file)
        with self._lock:
            success_changed = success_signature != self._success_signature
            latest_changed = latest_signature != self._latest_signature
            if not success_changed and not latest_changed:
                return self.status()
            self._success_signature = success_signature
            self._latest_signature = latest_signature
            if success_changed:
                self._select_complete_run()
            self._update_latest_run()
            return self.status()

    def refresh(self) -> Dict[str, Any]:
        with self._lock:
            self._success_signature = _signature(self.config.latest_success_file)
            self._latest_signature = _signature(self.config.latest_run_file)
            self._select_complete_run()
            self._update_latest_run()
            return self.status()

    def _manifests(self) -> List[Tuple[Path, Dict[str, Any]]]:
        root = self.config.runs_dir
        if not root.is_dir():
            return []
        found: List[Tuple[Path, Dict[str, Any]]] = []
        for manifest_path in root.glob("*/manifest.json"):
            manifest = _read_manifest(manifest_path)
            if manifest:
                found.append((manifest_path.parent, manifest))
        found.sort(
            key=lambda item: str(
                item[1].get("ended_at")
                or item[1].get("started_at")
                or item[1].get("created_at")
                or ""
            ),
            reverse=True,
        )
        return found

    def _update_latest_run(self) -> None:
        latest = _read_manifest(self.config.latest_run_file)
        if latest is None:
            manifests = self._manifests()
            latest = manifests[0][1] if manifests else None
        self._latest_run = _metadata(latest)
        if self._latest_run and str(self._latest_run.get("status", "")).lower() == "running":
            if not self._is_live_run(str(self._latest_run.get("run_id") or "")):
                self._latest_run["status"] = "stale"
                self._latest_run["health_state"] = "STALE"

    def _is_live_run(self, run_id: str) -> bool:
        if Path(monitor_service.config.project_root) == Path(self.config.project_root):
            return monitor_service.is_run_active(run_id)
        worker_lock = MonitoringWorkerLock(self.config.worker_lock_file)
        if not worker_lock.is_locked():
            return False
        return run_lock_is_active(
            self.config.lock_file,
            run_id,
            expected_pid=worker_lock.owner_pid,
        )

    def _select_complete_run(self) -> None:
        rejection_messages: List[str] = []
        for run_dir, manifest in self._manifests():
            reason = self._run_incompleteness(run_dir, manifest)
            if reason:
                rejection_messages.append(f"{run_dir.name}: {reason}")
                continue
            output_dir = run_dir / "output"
            source_paths = {
                key: output_dir / RUN_OUTPUTS[key]
                for key in DATA_SOURCES
            }
            metadata = _metadata(manifest)
            self.store.refresh(source_paths=source_paths, monitoring_run=metadata)
            if self.store.monitoring_run and self.store.monitoring_run.get("run_id") == manifest.get("run_id"):
                self._dashboard_run = metadata
                self._selection_message = (
                    f"A newer run was not applied ({rejection_messages[0]}); retaining the latest complete dashboard snapshot."
                    if rejection_messages
                    else None
                )
                return
            rejection_messages.append(f"{run_dir.name}: one or more output files could not be loaded")

        if self._dashboard_run is None:
            self._selection_message = (
                rejection_messages[0]
                if rejection_messages
                else "No complete successful monitoring run is available; showing canonical research data."
            )
        else:
            self._selection_message = (
                rejection_messages[0]
                if rejection_messages
                else "Retaining the last complete monitoring snapshot."
            )

    def _run_incompleteness(self, run_dir: Path, manifest: Dict[str, Any]) -> Optional[str]:
        if manifest.get("run_id") != run_dir.name:
            return "manifest run ID does not match its directory"
        if str(manifest.get("status", "")).lower() != "success":
            if (
                str(manifest.get("status", "")).lower() == "running"
                and not self._is_live_run(str(manifest.get("run_id") or ""))
            ):
                return "Previous scan incomplete."
            return f"run status is {manifest.get('status') or 'unknown'}"
        if str(manifest.get("platform", "")).lower() != "win32":
            return f"run platform is not Windows ({manifest.get('platform') or 'unknown'})"

        stages = manifest.get("stages")
        if not isinstance(stages, list):
            return "stage results are missing"
        stage_statuses: Dict[str, str] = {}
        for stage in stages:
            if not isinstance(stage, dict) or not isinstance(stage.get("name"), str):
                return "stage results are malformed"
            name = stage["name"]
            if name in stage_statuses:
                return f"duplicate stage result for {name}"
            stage_statuses[name] = str(stage.get("status", "")).lower()
        for stage_name in REQUIRED_STAGES:
            if stage_statuses.get(stage_name) != "success":
                return f"required stage '{stage_name}' did not succeed"

        output_dir = run_dir / "output"
        for filename in ALL_RUN_OUTPUTS:
            path = output_dir / filename
            if not self._has_readable_csv(path):
                return f"missing or unreadable output {filename}"

        checks = (
            (DRIVERS_ENRICHED_CSV, "drivers"),
            (BLOCKLIST_CSV, "blocklist"),
            (DRIVER_LEVEL_CSV, "cves"),
            (RISK_ASSESSMENT_CSV, "risk"),
        )
        for filename, domain in checks:
            rows, error, columns = _safe_read_csv(output_dir / filename)
            if error:
                return f"{filename}: {error}"
            error = _schema_error(domain, columns)
            if error:
                return f"{filename}: {error}"
            if domain in {"drivers", "blocklist", "cves", "risk"}:
                for row in rows:
                    if not (_preferred_hash(row) or _first_value(row, NAME_FIELDS)):
                        return f"{filename} contains a row without a driver identity"
                    if domain == "cves" and not _first_value(row, ("CVE_ID", "CVEID", "CVE", "cve_id")):
                        return f"{filename} contains a row without a CVE identifier"
        for filename in (NVD_CSV, VALIDATED_CVE_CSV, APPLICABILITY_CSV):
            rows, error, columns = _safe_read_csv(output_dir / filename)
            if error:
                return f"{filename}: {error}"
            if not columns or not ({"DriverSHA256", "SHA256"} & columns or set(NAME_FIELDS) & columns):
                return f"{filename} is missing driver identity columns"
            if not ({"CVE_ID", "CVEID", "CVE", "cve_id"} & columns):
                return f"{filename} is missing a CVE identifier column"
            if any(
                not (_preferred_hash(row) or _first_value(row, NAME_FIELDS))
                or not _first_value(row, ("CVE_ID", "CVEID", "CVE", "cve_id"))
                for row in rows
            ):
                return f"{filename} contains a row without driver identity or CVE identifier"
        return None

    @staticmethod
    def _has_readable_csv(path: Path) -> bool:
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as stream:
                rows = csv.reader(stream)
                header = next(rows, None)
                if not header or any(not cell.strip() for cell in header):
                    return False
                normalized = [cell.strip() for cell in header]
                if len(set(normalized)) != len(normalized):
                    return False
                return all(len(row) == len(header) for row in rows)
        except (OSError, UnicodeError, csv.Error):
            return False
dashboard_data_service = DashboardDataService(store, MonitorConfig.from_env())
