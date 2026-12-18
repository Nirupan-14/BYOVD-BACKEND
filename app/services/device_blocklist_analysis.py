from __future__ import annotations

import csv
import json
import logging
import os
import re
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import PROJECT_ROOT, RESEARCH_ENGINE_ROOT
from app.services.device_driver_inventory import device_driver_inventory_service
from app.services.local_analysis import local_analysis_available


logger = logging.getLogger(__name__)
DEVICE_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
RESULT_FIELDS = [
    "Name",
    "DisplayName",
    "State",
    "StartMode",
    "PathName",
    "ResolvedPath",
    "DriverPath",
    "CompanyName",
    "FileVersion",
    "ProductVersion",
    "SHA256",
    "SignatureStatus",
    "MatchFound",
    "AnalysisStatus",
    "MatchedRuleID",
    "MatchedFriendlyName",
    "Error",
]
INPUT_FIELDS = [
    "Name",
    "DisplayName",
    "State",
    "StartMode",
    "PathName",
    "ResolvedPath",
    "PathExists",
    "SHA256",
    "FileVersion",
    "ProductVersion",
    "CompanyName",
    "ProductName",
    "OriginalFilename",
    "SignatureStatus",
    "SignerSubject",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalise_sha256(value: Any) -> str:
    candidate = str(value or "").strip().lower()
    if candidate.startswith("0x"):
        candidate = candidate[2:]
    return candidate if re.fullmatch(r"[a-f0-9]{64}", candidate) else ""


def _driver_key(row: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(row.get("Name") or "").strip().casefold(),
        str(row.get("DisplayName") or "").strip().casefold(),
        str(row.get("ResolvedPath") or row.get("PathName") or "").strip().casefold(),
        _normalise_sha256(row.get("SHA256")),
    )


class BlocklistRequestError(RuntimeError):
    pass


class BlocklistUnavailable(BlocklistRequestError):
    pass


class BlocklistNoInventory(BlocklistRequestError):
    pass


class BlocklistAnalysisInProgress(BlocklistRequestError):
    pass


class BlocklistAnalysisFailed(BlocklistRequestError):
    pass


class BlocklistRunNotFound(BlocklistRequestError):
    pass


class DeviceBlocklistAnalysisService:
    """Runs and stores read-only blocklist analysis within the local device inventory."""

    def __init__(
        self,
        inventory_service: Any = None,
        project_root: Path = PROJECT_ROOT,
        analyzer_script: Optional[Path] = None,
        policy_xml: Optional[Path] = None,
        analysis_timeout: int = 300,
    ) -> None:
        self.inventory_service = inventory_service or device_driver_inventory_service
        self.project_root = Path(project_root).resolve()
        engine_root = RESEARCH_ENGINE_ROOT
        self.analyzer_script = Path(analyzer_script or (
            engine_root / "vulnerability-analysis" / "microsoft-blocklist" / "blocklist_analyzer.py"
        )).resolve()
        self.policy_xml = Path(policy_xml or (
            engine_root / "vulnerability-analysis" / "microsoft-blocklist" / "source" / "DriverPolicy_Enforced.xml"
        )).resolve()
        self.analysis_timeout = analysis_timeout
        self._analysis_lock = threading.Lock()

    def _device_root(self, device_id: str) -> Path:
        if not DEVICE_ID_PATTERN.fullmatch(device_id):
            raise BlocklistUnavailable("The current Windows device identifier is invalid.")
        return self.project_root / "monitoring" / "device-inventory" / device_id / "blocklist"

    @staticmethod
    def _write_json_atomic(path: Path, payload: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        temporary.replace(path)

    @staticmethod
    def _read_json(path: Path) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise BlocklistUnavailable(f"Could not read blocklist analysis metadata: {error}") from error
        if not isinstance(data, dict):
            raise BlocklistUnavailable("Blocklist analysis metadata has an invalid format.")
        return data

    def _read_manifest(
        self, root: Path, pointer_name: str, device_id: str
    ) -> Optional[Dict[str, Any]]:
        pointer = self._read_json(root / pointer_name)
        if pointer is None:
            return None
        run_id = str(pointer.get("run_id") or "")
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise BlocklistUnavailable("The blocklist analysis pointer contains an invalid run ID.")
        manifest = self._read_json(root / "runs" / run_id / "manifest.json")
        if manifest is None or manifest.get("run_id") != run_id:
            raise BlocklistUnavailable("The blocklist analysis pointer references a missing run.")
        device = manifest.get("device")
        if not isinstance(device, dict) or device.get("device_id") != device_id:
            raise BlocklistUnavailable("The blocklist analysis run does not belong to this device.")
        if pointer_name == "latest_success.json" and manifest.get("status") != "success":
            raise BlocklistUnavailable("The latest successful blocklist analysis is incomplete.")
        return manifest

    @staticmethod
    def _summary(rows: List[Dict[str, Any]]) -> Dict[str, int]:
        statuses = [str(row.get("AnalysisStatus") or "").upper() for row in rows]
        matches = sum(status == "MATCH_FOUND" for status in statuses)
        no_matches = sum(status == "NO_MATCH_FOUND" for status in statuses)
        missing_hashes = sum(status == "MISSING_OR_INVALID_SHA256" for status in statuses)
        errors = sum(status == "ANALYSIS_ERROR" for status in statuses)
        return {
            "total_analyzed": len(rows),
            "matches": matches,
            "no_matches": no_matches,
            "missing_or_invalid_sha256": missing_hashes,
            "analysis_errors": errors,
            "potential_matches": matches,
            "no_match": no_matches,
        }

    @staticmethod
    def _read_results(path: Path) -> List[Dict[str, str]]:
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as stream:
                reader = csv.DictReader(stream)
                if reader.fieldnames is None:
                    raise BlocklistUnavailable("The saved blocklist results file has no header.")
                return [
                    {str(key): str(value or "").strip() for key, value in row.items() if key is not None}
                    for row in reader
                ]
        except OSError as error:
            raise BlocklistUnavailable(f"Could not read saved blocklist results: {error}") from error
        except csv.Error as error:
            raise BlocklistUnavailable(f"Saved blocklist results are invalid: {error}") from error

    @staticmethod
    def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)

    def _write_input_snapshot(self, path: Path, drivers: List[Dict[str, Any]]) -> None:
        fields = list(INPUT_FIELDS)
        for driver in drivers:
            for key in driver:
                if key not in fields:
                    fields.append(key)
        self._write_csv(path, drivers, fields)

    @staticmethod
    def _error_rows(drivers: List[Dict[str, Any]], error: str) -> List[Dict[str, Any]]:
        return [
            {
                **{field: str(driver.get(field) or "") for field in INPUT_FIELDS},
                "DriverPath": str(driver.get("ResolvedPath") or driver.get("PathName") or ""),
                "MatchFound": "unknown",
                "AnalysisStatus": "ANALYSIS_ERROR",
                "MatchedRuleID": "",
                "MatchedFriendlyName": "",
                "Error": error,
            }
            for driver in drivers
        ]

    @staticmethod
    def _normalize_results(
        analyzer_rows: List[Dict[str, str]], drivers: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        grouped: Dict[Tuple[str, str, str, str], List[Dict[str, str]]] = {}
        for row in analyzer_rows:
            grouped.setdefault(_driver_key(row), []).append(row)

        normalized: List[Dict[str, Any]] = []
        for driver in drivers:
            key = _driver_key(driver)
            matches = grouped.get(key, [])
            if not matches:
                raise BlocklistAnalysisFailed(
                    f"The analyzer did not return a result for driver {driver.get('Name') or '(unnamed)'}."
                )

            first = matches[0]
            old_status = str(first.get("AnalysisStatus") or "")
            status_map = {
                "POTENTIAL_DENY_MATCH": "MATCH_FOUND",
                "NO_SHA256_MATCH_FOUND": "NO_MATCH_FOUND",
                "MISSING_OR_INVALID_SHA256": "MISSING_OR_INVALID_SHA256",
            }
            if old_status not in status_map:
                raise BlocklistAnalysisFailed(
                    f"The analyzer returned an unexpected status for driver {driver.get('Name') or '(unnamed)'}."
                )

            rule_pairs = []
            if old_status == "POTENTIAL_DENY_MATCH":
                seen_pairs = set()
                for match in matches:
                    pair = (match.get("MatchedRuleID", ""), match.get("MatchedFriendlyName", ""))
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        rule_pairs.append(pair)

            normalized.append(
                {
                    **{field: str(driver.get(field) or "") for field in INPUT_FIELDS},
                    "DriverPath": str(driver.get("ResolvedPath") or driver.get("PathName") or ""),
                    "SHA256": str(first.get("SHA256") or ""),
                    "MatchFound": (
                        "true" if old_status == "POTENTIAL_DENY_MATCH"
                        else "false" if old_status == "NO_SHA256_MATCH_FOUND"
                        else "unknown"
                    ),
                    "AnalysisStatus": status_map[old_status],
                    "MatchedRuleID": "; ".join(rule_id for rule_id, _ in rule_pairs),
                    "MatchedFriendlyName": "; ".join(name for _, name in rule_pairs),
                    "Error": "",
                }
            )
        return normalized

    @staticmethod
    def _inventory_scan(inventory: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        scan = inventory.get("latest_scan")
        if not isinstance(scan, dict):
            return None
        run_id = str(scan.get("run_id") or "")
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise BlocklistUnavailable("The latest successful inventory has an invalid scan ID.")
        return scan

    def _attempt_manifest(
        self,
        run_id: str,
        status: str,
        started_at: str,
        device: Dict[str, Any],
        scan: Optional[Dict[str, Any]],
        **extra: Any,
    ) -> Dict[str, Any]:
        manifest: Dict[str, Any] = {
            "run_id": run_id,
            "status": status,
            "started_at": started_at,
            "completed_at": _utc_now() if status != "running" else None,
            "device": device,
            "inventory_scan_id": (scan or {}).get("run_id"),
            "inventory_scan_completed_at": (scan or {}).get("completed_at"),
            "data_source": "Current device Driver Inventory scan + Microsoft enforced policy XML SHA256 rules",
        }
        manifest.update(extra)
        return manifest

    def analyze(self) -> Dict[str, Any]:
        allowed, reason = local_analysis_available(self.analyzer_script)
        if not allowed:
            raise BlocklistUnavailable(reason)
        if not self._analysis_lock.acquire(blocking=False):
            raise BlocklistAnalysisInProgress("A blocklist analysis is already running for this backend.")
        try:
            inventory = self.inventory_service.get_inventory()
            device = inventory.get("device")
            if not isinstance(device, dict):
                raise BlocklistUnavailable(str(
                    inventory.get("error")
                    or "Current-device Windows blocklist analysis is unavailable on this backend."
                ))

            device_id = str(device.get("device_id") or "")
            root = self._device_root(device_id)
            run_id = uuid.uuid4().hex
            started_at = _utc_now()
            scan = self._inventory_scan(inventory)
            drivers = list(inventory.get("drivers") or [])
            run_dir = root / "runs" / run_id
            manifest = self._attempt_manifest(run_id, "running", started_at, device, scan)
            self._write_json_atomic(run_dir / "manifest.json", manifest)
            self._write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})

            try:
                if scan is None:
                    raise BlocklistNoInventory(
                        "No completed Driver Inventory scan exists for this device. Run Driver Inventory first."
                    )
                if not self.policy_xml.is_file():
                    raise BlocklistAnalysisFailed(
                        f"Microsoft policy XML was not found: {self.policy_xml}"
                    )
                if not self.analyzer_script.is_file():
                    raise BlocklistAnalysisFailed(
                        f"Microsoft blocklist analyzer was not found: {self.analyzer_script}"
                    )

                input_path = run_dir / "drivers_enriched.csv"
                output_path = run_dir / "results.csv"
                log_path = run_dir / "analysis.log"
                self._write_input_snapshot(input_path, drivers)

                environment = os.environ.copy()
                environment.update(
                    {
                        "BYOVD_BLOCKLIST_INPUT_CSV": str(input_path),
                        "BYOVD_BLOCKLIST_POLICY_XML": str(self.policy_xml),
                        "BYOVD_BLOCKLIST_OUTPUT_CSV": str(output_path),
                        "BYOVD_BLOCKLIST_LOG_FILE": str(log_path),
                    }
                )
                try:
                    process = subprocess.run(
                        [sys.executable, str(self.analyzer_script)],
                        cwd=str(self.project_root),
                        env=environment,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=self.analysis_timeout,
                        check=False,
                    )
                except (OSError, subprocess.TimeoutExpired) as error:
                    raise BlocklistAnalysisFailed(f"Could not run blocklist analysis: {error}") from error

                if process.returncode != 0:
                    detail = process.stderr.strip() or process.stdout.strip() or "Analyzer exited unsuccessfully."
                    raise BlocklistAnalysisFailed(f"Microsoft blocklist analysis failed: {detail}")
                if not output_path.is_file():
                    raise BlocklistAnalysisFailed("The analyzer completed without writing its result file.")

                analyzer_rows = self._read_results(output_path)
                results = self._normalize_results(analyzer_rows, drivers)
                self._write_csv(output_path, results, RESULT_FIELDS)
                completed_at = _utc_now()
                summary = self._summary(results)
                manifest = self._attempt_manifest(
                    run_id,
                    "success",
                    started_at,
                    device,
                    scan,
                    completed_at=completed_at,
                    summary=summary,
                    result_count=len(results),
                    result_file="results.csv",
                    input_file="drivers_enriched.csv",
                )
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(root / "latest_success.json", {"run_id": run_id})
                self._write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})
                return self.get_current()
            except (
                BlocklistNoInventory,
                BlocklistAnalysisFailed,
                BlocklistUnavailable,
                OSError,
                UnicodeError,
                csv.Error,
            ) as error:
                message = str(error)
                error_rows = self._error_rows(drivers, message)
                self._write_csv(run_dir / "results.csv", error_rows, RESULT_FIELDS)
                failed_at = _utc_now()
                manifest = self._attempt_manifest(
                    run_id,
                    "failed",
                    started_at,
                    device,
                    scan,
                    completed_at=failed_at,
                    error=message,
                    summary=self._summary(error_rows),
                    result_count=len(error_rows),
                    result_file="results.csv",
                    input_file="drivers_enriched.csv" if scan else None,
                )
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(root / "latest_attempt.json", {"run_id": run_id})
                if isinstance(error, BlocklistNoInventory):
                    raise
                logger.error("Device blocklist analysis %s failed: %s", run_id, message)
                raise BlocklistAnalysisFailed(message) from error
        finally:
            self._analysis_lock.release()

    @staticmethod
    def _select_rows(rows: List[Dict[str, Any]], q: str, status: str, company: str) -> List[Dict[str, Any]]:
        query = q.strip().casefold()
        requested_status = status.strip().casefold()
        requested_company = company.strip().casefold()
        selected = []
        for row in rows:
            if requested_status and str(row.get("AnalysisStatus") or "").casefold() != requested_status:
                continue
            if requested_company and requested_company not in str(row.get("CompanyName") or "").casefold():
                continue
            searchable = " ".join(
                str(row.get(field) or "")
                for field in ("Name", "DisplayName", "SHA256", "MatchedRuleID", "MatchedFriendlyName")
            ).casefold()
            if query and query not in searchable:
                continue
            selected.append(row)
        return selected

    @staticmethod
    def _paginate(
        rows: List[Dict[str, Any]], page: int, page_size: int, sort_by: str, sort_dir: str
    ) -> Dict[str, Any]:
        keys = set(rows[0]) if rows else set(RESULT_FIELDS)
        key = sort_by if sort_by in keys else "Name"
        descending = sort_dir.casefold() == "desc"
        rows = sorted(rows, key=lambda row: str(row.get(key) or "").casefold(), reverse=descending)
        total = len(rows)
        total_pages = max(1, (total + page_size - 1) // page_size)
        start = (page - 1) * page_size
        return {
            "items": rows[start : start + page_size],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
        }

    def _load_run_rows(self, root: Path, manifest: Dict[str, Any]) -> List[Dict[str, str]]:
        run_id = str(manifest.get("run_id") or "")
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise BlocklistUnavailable("The blocklist run contains an invalid run ID.")
        return self._read_results(root / "runs" / run_id / "results.csv")

    def get_current(
        self,
        q: str = "",
        status: str = "",
        company: str = "",
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "Name",
        sort_dir: str = "asc",
        include_all_rows: bool = False,
    ) -> Dict[str, Any]:
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        scan = self._inventory_scan(inventory)
        if device is None:
            return self._empty_response(
                "unsupported",
                str(inventory.get("error") or "Current-device Windows discovery is unavailable."),
            )

        root = self._device_root(str(device.get("device_id") or ""))
        latest_success = self._read_manifest(root, "latest_success.json", str(device["device_id"]))
        latest_attempt = self._read_manifest(root, "latest_attempt.json", str(device["device_id"]))
        current_scan_id = str((scan or {}).get("run_id") or "")
        success_is_fresh = bool(
            latest_success and latest_success.get("inventory_scan_id") == current_scan_id and current_scan_id
        )
        failed_current_attempt = bool(
            latest_attempt
            and latest_attempt.get("status") == "failed"
            and latest_attempt.get("inventory_scan_id") == current_scan_id
            and current_scan_id
        )

        if scan is None:
            analysis_status = "no_inventory"
        elif failed_current_attempt:
            analysis_status = "failed"
        elif success_is_fresh:
            analysis_status = "success"
        elif latest_success:
            analysis_status = "stale"
        else:
            analysis_status = "not_analyzed"

        selected_manifest = latest_success if scan else None
        if (
            scan
            and latest_attempt
            and latest_attempt.get("status") == "failed"
            and latest_attempt.get("inventory_scan_id") == current_scan_id
            and not success_is_fresh
        ):
            selected_manifest = latest_attempt
        rows = self._load_run_rows(root, selected_manifest) if selected_manifest else []
        summary = self._summary(rows)
        filtered_rows = self._select_rows(rows, q, status, company)
        page_data = self._paginate(filtered_rows, page, page_size, sort_by, sort_dir)
        charts = {
            "analysis_status": [
                {"name": name, "value": count}
                for name, count in sorted(
                    {
                        current: sum(
                            str(row.get("AnalysisStatus") or "").upper() == current
                            for row in rows
                        )
                        for current in {str(row.get("AnalysisStatus") or "").upper() for row in rows}
                    }.items()
                )
            ]
        }
        response = {
            **page_data,
            "data_source": "Current device Driver Inventory scan + Microsoft enforced policy XML SHA256 rules",
            "analysis_status": analysis_status,
            "is_fresh": success_is_fresh,
            "device": device,
            "inventory_scan": {
                "run_id": (scan or {}).get("run_id"),
                "completed_at": (scan or {}).get("completed_at"),
            } if scan else None,
            "results_inventory_scan_id": (selected_manifest or {}).get("inventory_scan_id"),
            "latest_analysis": latest_success,
            "latest_attempt": latest_attempt,
            "summary": summary,
            "charts": charts,
            "items": page_data["items"],
            "total": page_data["total"],
            "page": page_data["page"],
            "page_size": page_data["page_size"],
            "total_pages": page_data["total_pages"],
            "error": (
                (latest_attempt or {}).get("error")
                if latest_attempt and latest_attempt.get("status") == "failed"
                else None
            ),
            "interpretation_note": (
                "A match is evidence that the SHA256 appears in the Microsoft policy XML; "
                "it does not by itself confirm exploitability or current vulnerability."
            ),
        }
        if include_all_rows:
            response["all_rows"] = rows
        return response

    @staticmethod
    def _empty_response(status: str, error: str) -> Dict[str, Any]:
        return {
            "items": [],
            "total": 0,
            "page": 1,
            "page_size": 25,
            "total_pages": 1,
            "data_source": "Current device Driver Inventory scan + Microsoft enforced policy XML SHA256 rules",
            "analysis_status": status,
            "is_fresh": False,
            "device": None,
            "inventory_scan": None,
            "latest_analysis": None,
            "latest_attempt": None,
            "summary": DeviceBlocklistAnalysisService._summary([]),
            "charts": {"analysis_status": []},
            "error": error,
            "interpretation_note": (
                "A match is evidence that the SHA256 appears in the Microsoft policy XML; "
                "it does not by itself confirm exploitability or current vulnerability."
            ),
        }

    def list_runs(self, limit: int = 50) -> Dict[str, Any]:
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        if device is None:
            return {"device": None, "items": [], "total": 0}
        root = self._device_root(str(device.get("device_id") or ""))
        runs_dir = root / "runs"
        items = []
        if runs_dir.is_dir():
            for manifest_path in runs_dir.glob("*/manifest.json"):
                manifest = self._read_json(manifest_path)
                manifest_device = manifest.get("device") if manifest else None
                if not manifest or not isinstance(manifest_device, dict) or manifest_device.get("device_id") != device["device_id"]:
                    continue
                items.append(manifest)
        items.sort(
            key=lambda item: str(item.get("completed_at") or item.get("started_at") or ""),
            reverse=True,
        )
        return {"device": device, "items": items[:limit], "total": len(items)}

    def get_run(
        self,
        run_id: str,
        q: str = "",
        status: str = "",
        company: str = "",
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "Name",
        sort_dir: str = "asc",
    ) -> Dict[str, Any]:
        if not RUN_ID_PATTERN.fullmatch(run_id):
            raise BlocklistRunNotFound("Blocklist analysis run was not found.")
        inventory = self.inventory_service.get_inventory()
        device = inventory.get("device") if isinstance(inventory.get("device"), dict) else None
        if device is None:
            raise BlocklistRunNotFound("Blocklist analysis run was not found for this device.")
        root = self._device_root(str(device.get("device_id") or ""))
        manifest = self._read_json(root / "runs" / run_id / "manifest.json")
        manifest_device = manifest.get("device") if manifest else None
        if not manifest or not isinstance(manifest_device, dict) or manifest_device.get("device_id") != device["device_id"]:
            raise BlocklistRunNotFound("Blocklist analysis run was not found for this device.")
        rows = self._load_run_rows(root, manifest)
        filtered_rows = self._select_rows(rows, q, status, company)
        return {
            **self._paginate(filtered_rows, page, page_size, sort_by, sort_dir),
            "run": manifest,
            "is_current": bool(
                manifest.get("inventory_scan_id")
                and manifest.get("inventory_scan_id") == (inventory.get("latest_scan") or {}).get("run_id")
            ),
        }

    def export_current(self) -> Tuple[str, str]:
        response = self.get_current(page=1, page_size=200)
        latest = response.get("latest_analysis")
        inventory_scan = response.get("inventory_scan")
        if not latest or not response.get("is_fresh") or not inventory_scan:
            raise BlocklistNoInventory(
                "There are no blocklist results for the current inventory scan. Analyze the current inventory first."
            )
        root = self._device_root(str(response["device"]["device_id"]))
        rows = self._load_run_rows(root, latest)
        output = StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=RESULT_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        hostname = re.sub(r"[^A-Za-z0-9_-]+", "-", str(response["device"].get("hostname") or "device")).strip("-")
        return output.getvalue(), f"blocklist-results-{hostname}.csv"


device_blocklist_analysis_service = DeviceBlocklistAnalysisService()
