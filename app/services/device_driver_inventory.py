from __future__ import annotations

import csv
import hashlib
import json
import logging
import os
import platform
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from app.config import PROJECT_ROOT, RESEARCH_ENGINE_ROOT
from app.services.dashboard_data_service import dashboard_data_service
from app.services.local_analysis import local_analysis_available


DATA_SOURCE = "Windows CIM Win32_SystemDriver with local file metadata"
DEVICE_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


class DriverInventoryError(RuntimeError):
    pass


class DriverInventoryUnavailable(DriverInventoryError):
    pass


class DriverScanInProgress(DriverInventoryError):
    pass


class DriverScanCancelled(DriverInventoryError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_sha256(value: Any) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{64}", str(value or "").strip()))


def _device_identity() -> Dict[str, str]:
    script = r"""
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$machineGuid = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
$product = Get-CimInstance -ClassName Win32_ComputerSystemProduct
[PSCustomObject]@{
    Hostname = $env:COMPUTERNAME
    WindowsVersion = $os.Caption
    WindowsVersionNumber = $os.Version
    WindowsBuild = $os.BuildNumber
    Architecture = $os.OSArchitecture
    MachineGuid = $machineGuid
    ProductUuid = $product.UUID
} | ConvertTo-Json -Compress
"""
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DriverInventoryError(f"Could not identify the Windows device: {error}") from error

    if result.returncode != 0:
        raise DriverInventoryError(
            "Could not identify the Windows device: "
            + (result.stderr.strip() or "PowerShell returned an error.")
        )

    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise DriverInventoryError("Windows returned invalid device identity data.") from error
    if not isinstance(raw, dict):
        raise DriverInventoryError("Windows returned an unexpected device identity format.")

    invalid_ids = {
        "",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "unknown",
    }
    stable_ids = [
        value
        for value in (str(raw.get("MachineGuid") or "").strip(), str(raw.get("ProductUuid") or "").strip())
        if value.casefold() not in invalid_ids
    ]
    if not stable_ids:
        raise DriverInventoryError("Windows did not provide a stable device identifier.")

    device_id = hashlib.sha256("|".join(stable_ids).casefold().encode("utf-8")).hexdigest()[:32]
    return {
        "device_id": device_id,
        "hostname": str(raw.get("Hostname") or platform.node()).strip(),
        "windows_version": str(raw.get("WindowsVersion") or "").strip(),
        "windows_version_number": str(raw.get("WindowsVersionNumber") or "").strip(),
        "windows_build": str(raw.get("WindowsBuild") or "").strip(),
        "architecture": str(raw.get("Architecture") or "").strip(),
    }


class DeviceDriverInventoryService:
    """Stores and serves completed driver scans isolated by the local Windows device."""

    def __init__(
        self,
        project_root: Path = PROJECT_ROOT,
        platform_name: Optional[str] = None,
        device_info_provider: Optional[Callable[[], Dict[str, str]]] = None,
    ) -> None:
        self.project_root = Path(project_root).resolve()
        self.engine_root = RESEARCH_ENGINE_ROOT
        self.platform_name = platform_name or sys.platform
        self.device_info_provider = device_info_provider or _device_identity
        self._scan_lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._cancel_file: Optional[Path] = None

    def _unsupported_payload(self) -> Dict[str, Any]:
        return {
            "data_source": DATA_SOURCE,
            "scan_status": "unsupported",
            "device": None,
            "latest_scan": None,
            "latest_attempt": None,
            "last_successful_scan_at": None,
            "summary": self._summarize([]),
            "drivers": [],
            "error": "Local Windows driver discovery is unavailable because the backend is not running on Windows.",
        }

    @staticmethod
    def _summarize(drivers: List[Dict[str, str]]) -> Dict[str, int]:
        total = len(drivers)
        running = sum(1 for row in drivers if row.get("State", "").strip().casefold() == "running")
        stopped = sum(1 for row in drivers if row.get("State", "").strip().casefold() == "stopped")
        missing_paths = sum(1 for row in drivers if row.get("PathExists", "").strip().casefold() not in {"yes", "true", "1"})
        hashes_available = sum(1 for row in drivers if _is_sha256(row.get("SHA256")))
        return {
            "total": total,
            "running": running,
            "stopped": stopped,
            "missing_paths": missing_paths,
            "hashes_available": hashes_available,
            "hashes_missing": total - hashes_available,
        }

    def _device_root(self, device_id: str) -> Path:
        if not DEVICE_ID_PATTERN.fullmatch(device_id):
            raise DriverInventoryError("Invalid local device identifier.")
        return self.project_root / "monitoring" / "device-inventory" / device_id

    @staticmethod
    def _read_json(path: Path) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    @staticmethod
    def _write_json_atomic(path: Path, data: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
        temporary.replace(path)

    def _read_manifest(self, root: Path, pointer_name: str, device_id: str) -> Optional[Dict[str, Any]]:
        pointer = self._read_json(root / pointer_name)
        if not pointer:
            return None
        run_id = str(pointer.get("run_id") or "")
        if not RUN_ID_PATTERN.fullmatch(run_id):
            return None
        manifest = self._read_json(root / "runs" / run_id / "manifest.json")
        manifest_device = manifest.get("device") if manifest else None
        if not manifest or manifest.get("run_id") != run_id:
            return None
        if not isinstance(manifest_device, dict) or manifest_device.get("device_id") != device_id:
            return None
        if pointer_name == "latest_success.json" and str(manifest.get("status", "")).lower() != "success":
            return None
        return manifest

    @staticmethod
    def _read_records(path: Path) -> List[Dict[str, str]]:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames is None:
                raise DriverInventoryError("The completed scan CSV has no header.")
            return [
                {str(key): str(value or "").strip() for key, value in row.items() if key is not None}
                for row in reader
            ]

    def get_inventory(self, device_info: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if self.platform_name != "win32":
            return self._unsupported_payload()

        try:
            device = device_info or self.device_info_provider()
            device_id = str(device.get("device_id") or "")
            root = self._device_root(device_id)
        except DriverInventoryError as error:
            return {
                **self._unsupported_payload(),
                "scan_status": "error",
                "error": str(error),
            }

        latest_scan = self._read_manifest(root, "latest_success.json", device_id)
        latest_attempt = self._read_manifest(root, "latest_attempt.json", device_id)
        drivers: List[Dict[str, str]] = []
        error = None

        if latest_scan:
            records_path = root / "runs" / str(latest_scan["run_id"]) / "output" / "drivers_enriched.csv"
            try:
                drivers = self._read_records(records_path)
            except (OSError, DriverInventoryError) as read_error:
                error = f"Could not read the latest successful device scan: {read_error}"
                latest_scan = None

        attempt_status = str((latest_attempt or {}).get("status") or "").lower()
        if attempt_status == "failed":
            error = str(latest_attempt.get("error") or "The latest device scan failed.")
            scan_status = "failed"
        elif attempt_status == "cancelled":
            error = str(latest_attempt.get("error") or "The latest device scan was cancelled.")
            scan_status = "cancelled"
        elif attempt_status == "running":
            scan_status = "running"
        elif latest_scan:
            scan_status = "success"
        elif error:
            scan_status = "error"
        else:
            scan_status = "not_scanned"

        return {
            "data_source": DATA_SOURCE,
            "scan_status": scan_status,
            "device": device,
            "latest_scan": latest_scan,
            "latest_attempt": latest_attempt,
            "last_successful_scan_at": (latest_scan or {}).get("completed_at"),
            "summary": self._summarize(drivers),
            "drivers": drivers,
            "error": error,
        }

    @staticmethod
    def _terminate_process_tree(process: subprocess.Popen[str]) -> None:
        if process.poll() is not None:
            return
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                logging.error("Could not terminate child process tree for PID %s: %s", process.pid, error)
        if process.poll() is None:
            try:
                process.terminate()
                process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    process.kill()
                    process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired) as error:
                    logging.error("Could not confirm scan stage process %s has exited: %s", process.pid, error)

    def _cancel_requested(self) -> bool:
        return self._cancel_event.is_set() or bool(self._cancel_file and self._cancel_file.is_file())

    def request_cancel(self) -> Dict[str, Any]:
        if not self._scan_lock.locked():
            return {"cancel_requested": False, "message": "No local Windows driver scan is running."}
        self._cancel_event.set()
        if self._cancel_file is not None:
            try:
                self._cancel_file.write_text("cancel requested\n", encoding="utf-8")
            except OSError as error:
                raise DriverInventoryError(f"Could not record the scan cancellation request: {error}") from error
        return {"cancel_requested": True, "message": "Cancellation requested; the active stage is stopping."}

    def _run_stage(
        self,
        script: Path,
        run_dir: Path,
        environment: Dict[str, str],
        label: str,
        timeout: int,
        progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        process: Optional[subprocess.Popen[str]] = None
        started = time.monotonic()
        stdout = ""
        stderr = ""
        try:
            progress_path = environment.get("BYOVD_METADATA_PROGRESS_FILE")

            def publish_stage_progress() -> None:
                if not progress_callback or not progress_path or not Path(progress_path).is_file():
                    return
                try:
                    progress = json.loads(Path(progress_path).read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as error:
                    logging.warning("Could not read %s progress: %s", label, error)
                else:
                    if isinstance(progress, dict):
                        progress_callback(progress)

            process = subprocess.Popen(
                [sys.executable, str(script)],
                cwd=str(self.project_root),
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0,
            )
            while True:
                if self._cancel_requested():
                    self._terminate_process_tree(process)
                    stdout, stderr = process.communicate()
                    publish_stage_progress()
                    self._write_stage_logs(run_dir, label, stdout, stderr)
                    raise DriverScanCancelled(f"{label} was cancelled by the user.")
                try:
                    stdout, stderr = process.communicate(timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    publish_stage_progress()
                    if time.monotonic() - started >= timeout:
                        self._terminate_process_tree(process)
                        stdout, stderr = process.communicate()
                        publish_stage_progress()
                        self._write_stage_logs(run_dir, label, stdout, stderr)
                        raise DriverInventoryError(f"{label} timed out after {timeout} seconds.")
            publish_stage_progress()
        except KeyboardInterrupt as error:
            if process is not None:
                self._terminate_process_tree(process)
                stdout, stderr = process.communicate()
                self._write_stage_logs(run_dir, label, stdout, stderr)
            raise DriverScanCancelled(f"{label} was interrupted and cancelled.") from error
        except OSError as error:
            raise DriverInventoryError(f"Could not start {label}: {error}") from error

        self._write_stage_logs(run_dir, label, stdout, stderr)
        if process is None:
            raise DriverInventoryError(f"Could not start {label}.")
        if process.returncode in (130, 3221225786, -1073741510):
            raise DriverScanCancelled(f"{label} was interrupted (exit code {process.returncode}).")
        if process.returncode != 0:
            details = (stderr or stdout or "").strip()
            message = f"{label} failed with exit code {process.returncode}."
            if details:
                message = f"{message} {details[-2000:]}"
            raise DriverInventoryError(message)

    @staticmethod
    def _write_stage_logs(run_dir: Path, label: str, stdout: str, stderr: str) -> None:
        (run_dir / "logs" / f"{label}.stdout.log").write_text(stdout or "", encoding="utf-8")
        (run_dir / "logs" / f"{label}.stderr.log").write_text(stderr or "", encoding="utf-8")

    def scan_now(self) -> Dict[str, Any]:
        allowed, reason = local_analysis_available(self.engine_root / "driver-discovery" / "main.py")
        if not allowed:
            raise DriverInventoryUnavailable(reason)
        if self.platform_name != "win32":
            raise DriverInventoryUnavailable(
                "Local Windows driver discovery is unavailable because the backend is not running on Windows."
            )
        if not self._scan_lock.acquire(blocking=False):
            raise DriverScanInProgress("A local Windows driver scan is already running.")

        self._cancel_event.clear()
        self._cancel_file = None
        run_dir: Optional[Path] = None
        manifest: Optional[Dict[str, Any]] = None
        device_root: Optional[Path] = None
        started_monotonic = time.monotonic()
        try:
            try:
                device = self.device_info_provider()
                device_id = str(device.get("device_id") or "")
                device_root = self._device_root(device_id)
            except DriverInventoryError:
                raise
            except Exception as error:
                raise DriverInventoryError(f"Could not identify the Windows device: {error}") from error

            run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:8]
            run_dir = device_root / "runs" / run_id
            output_dir = run_dir / "output"
            logs_dir = run_dir / "logs"
            self._cancel_file = run_dir / "cancel.requested"
            output_dir.mkdir(parents=True, exist_ok=False)
            logs_dir.mkdir(parents=True, exist_ok=True)

            manifest = {
                "run_id": run_id,
                "status": "running",
                "data_source": DATA_SOURCE,
                "device": device,
                "started_at": _utc_now(),
                "completed_at": None,
                "error": None,
                "current_stage": "driver_discovery",
                "duration_seconds": 0.0,
                "drivers_discovered": 0,
                "progress": {
                    "drivers_total": None,
                    "drivers_processed": 0,
                    "metadata_successful": 0,
                    "metadata_errors": 0,
                    "current_driver": None,
                },
                "metadata": {
                    "drivers_discovered": 0,
                    "drivers_processed": 0,
                    "metadata_successful": 0,
                    "metadata_errors": 0,
                },
                "stages": {
                    "driver_discovery": {"status": "pending", "started_at": None, "completed_at": None, "duration_seconds": None, "error": None},
                    "metadata_collection": {"status": "pending", "started_at": None, "completed_at": None, "duration_seconds": None, "error": None},
                },
            }
            self._write_json_atomic(run_dir / "manifest.json", manifest)
            self._write_json_atomic(self._device_root(device_id) / "latest_attempt.json", manifest)

            def publish_progress(progress: Optional[Dict[str, Any]] = None) -> None:
                if manifest is None or run_dir is None or device_root is None:
                    return
                if progress:
                    manifest["progress"] = {**manifest.get("progress", {}), **progress}
                manifest["duration_seconds"] = round(time.monotonic() - started_monotonic, 3)
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(device_root / "latest_attempt.json", manifest)

            def run_stage(script: Path, label: str, timeout: int, environment: Dict[str, str]) -> None:
                stage = manifest["stages"][label]
                stage["status"] = "running"
                stage["started_at"] = _utc_now()
                manifest["current_stage"] = label
                publish_progress()
                stage_started = time.monotonic()
                try:
                    self._run_stage(
                        script,
                        run_dir,
                        environment,
                        label,
                        timeout,
                        progress_callback=publish_progress,
                    )
                except (DriverInventoryError, DriverScanCancelled) as error:
                    stage["status"] = "cancelled" if isinstance(error, DriverScanCancelled) else "failed"
                    stage["completed_at"] = _utc_now()
                    stage["duration_seconds"] = round(time.monotonic() - stage_started, 3)
                    stage["error"] = str(error)
                    publish_progress()
                    raise
                stage["status"] = "success"
                stage["completed_at"] = _utc_now()
                stage["duration_seconds"] = round(time.monotonic() - stage_started, 3)
                publish_progress()

            environment = os.environ.copy()
            environment.update({
                "BYOVD_PROJECT_ROOT": str(self.project_root),
                "BYOVD_DRIVERS_OUTPUT_CSV": str(output_dir / "drivers.csv"),
                "BYOVD_DISCOVERY_LOG_FILE": str(logs_dir / "driver_discovery.log"),
            })
            run_stage(
                self.engine_root / "driver-discovery" / "main.py",
                "driver_discovery",
                180,
                environment,
            )
            raw_csv = output_dir / "drivers.csv"
            if not raw_csv.is_file():
                raise DriverInventoryError("Driver discovery completed without producing a driver CSV.")
            discovered_records = self._read_records(raw_csv)
            manifest["drivers_discovered"] = len(discovered_records)
            manifest["progress"]["drivers_total"] = len(discovered_records)
            manifest["metadata"]["drivers_discovered"] = len(discovered_records)

            environment.update({
                "BYOVD_DRIVERS_INPUT_CSV": str(raw_csv),
                "BYOVD_DRIVERS_ENRICHED_OUTPUT_CSV": str(output_dir / "drivers_enriched.csv"),
                "BYOVD_METADATA_LOG_FILE": str(logs_dir / "metadata_collection.log"),
                "BYOVD_METADATA_PROGRESS_FILE": str(logs_dir / "metadata_progress.json"),
            })
            run_stage(
                self.engine_root / "vulnerability-analysis" / "metadata" / "metadata_collector.py",
                "metadata_collection",
                1800,
                environment,
            )
            enriched_csv = output_dir / "drivers_enriched.csv"
            if not enriched_csv.is_file():
                raise DriverInventoryError("Metadata collection completed without producing an enriched driver CSV.")
            enriched_records = self._read_records(enriched_csv)
            if len(enriched_records) != len(discovered_records):
                raise DriverInventoryError(
                    f"Metadata collection produced {len(enriched_records)} records for "
                    f"{len(discovered_records)} discovered drivers."
                )
            metadata_errors = sum(bool(row.get("MetadataError")) for row in enriched_records)
            metadata_summary = {
                "drivers_discovered": len(discovered_records),
                "drivers_processed": len(enriched_records),
                "metadata_successful": len(enriched_records) - metadata_errors,
                "metadata_errors": metadata_errors,
            }
            manifest["metadata"] = metadata_summary
            manifest["progress"] = {
                **manifest["progress"],
                "drivers_total": len(discovered_records),
                "drivers_processed": len(enriched_records),
                "metadata_successful": metadata_summary["metadata_successful"],
                "metadata_errors": metadata_errors,
            }

            manifest["status"] = "success"
            manifest["completed_at"] = _utc_now()
            manifest["duration_seconds"] = round(time.monotonic() - started_monotonic, 3)
            manifest["current_stage"] = None
            self._write_json_atomic(run_dir / "manifest.json", manifest)
            self._write_json_atomic(device_root / "latest_attempt.json", manifest)
            self._write_json_atomic(device_root / "latest_success.json", manifest)
        except DriverScanCancelled as error:
            if manifest is not None and run_dir is not None:
                manifest["status"] = "cancelled"
                manifest["completed_at"] = _utc_now()
                manifest["duration_seconds"] = round(time.monotonic() - started_monotonic, 3)
                manifest["error"] = str(error)
                manifest["current_stage"] = None
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(run_dir.parent.parent / "latest_attempt.json", manifest)
            raise
        except DriverInventoryError as error:
            if manifest is not None and run_dir is not None:
                manifest["status"] = "failed"
                manifest["completed_at"] = _utc_now()
                manifest["duration_seconds"] = round(time.monotonic() - started_monotonic, 3)
                manifest["error"] = str(error)
                manifest["current_stage"] = None
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(run_dir.parent.parent / "latest_attempt.json", manifest)
            raise
        except Exception as error:
            failure = DriverInventoryError(f"Device driver scan failed: {error}")
            if manifest is not None and run_dir is not None:
                manifest["status"] = "failed"
                manifest["completed_at"] = _utc_now()
                manifest["duration_seconds"] = round(time.monotonic() - started_monotonic, 3)
                manifest["error"] = str(failure)
                manifest["current_stage"] = None
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(run_dir.parent.parent / "latest_attempt.json", manifest)
            raise failure from error
        except KeyboardInterrupt as error:
            cancelled = DriverScanCancelled("The device driver scan was interrupted and cancelled.")
            if manifest is not None and run_dir is not None:
                manifest["status"] = "cancelled"
                manifest["completed_at"] = _utc_now()
                manifest["duration_seconds"] = round(time.monotonic() - started_monotonic, 3)
                manifest["error"] = str(cancelled)
                manifest["current_stage"] = None
                self._write_json_atomic(run_dir / "manifest.json", manifest)
                self._write_json_atomic(run_dir.parent.parent / "latest_attempt.json", manifest)
            raise cancelled from error
        finally:
            self._cancel_file = None
            self._scan_lock.release()

        return self.get_inventory(device_info=device)


device_driver_inventory_service = DeviceDriverInventoryService()
