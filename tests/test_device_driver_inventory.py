from __future__ import annotations

import csv
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Dict, List

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app
from app.routes import drivers as drivers_route
from app.services.device_driver_inventory import (
    DeviceDriverInventoryService,
    DriverInventoryError,
    DriverScanCancelled,
    DriverScanInProgress,
)


DEVICE_A = {
    "device_id": "a" * 32,
    "hostname": "DEVICE-A",
    "windows_version": "Windows 11 Pro",
    "windows_version_number": "10.0.26100",
    "windows_build": "26100",
    "architecture": "64-bit",
}
DEVICE_B = {**DEVICE_A, "device_id": "b" * 32, "hostname": "DEVICE-B"}

RAW_FIELDS = [
    "Name",
    "DisplayName",
    "State",
    "StartMode",
    "PathName",
    "ResolvedPath",
    "PathExists",
]
ENRICHED_FIELDS = RAW_FIELDS + [
    "SHA256",
    "FileVersion",
    "ProductVersion",
    "CompanyName",
    "ProductName",
    "OriginalFilename",
    "SignatureStatus",
    "SignerSubject",
]


def _row(name: str, state: str, exists: str, sha256: str = "") -> Dict[str, str]:
    path = f"C:\\Windows\\System32\\drivers\\{name}.sys"
    return {
        "Name": name,
        "DisplayName": f"{name} display",
        "State": state,
        "StartMode": "Auto",
        "PathName": path,
        "ResolvedPath": path,
        "PathExists": exists,
        "SHA256": sha256,
        "FileVersion": "1.2.3.4",
        "ProductVersion": "1.2.3.4",
        "CompanyName": "Research Test",
        "ProductName": "Test Product",
        "OriginalFilename": f"{name}.sys",
        "SignatureStatus": "Valid",
        "SignerSubject": "CN=Research Test",
    }


def _write_csv(path: Path, fields: List[str], rows: List[Dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _service(
    tmp_path: Path,
    device: Dict[str, str] = DEVICE_A,
    rows: List[Dict[str, str]] | None = None,
) -> DeviceDriverInventoryService:
    service = DeviceDriverInventoryService(
        project_root=tmp_path,
        platform_name="win32",
        device_info_provider=lambda: dict(device),
    )
    discovered = rows if rows is not None else [_row("LocalDrv", "Running", "Yes", "a" * 64)]
    should_fail_metadata = False

    def run_stage(
        script: Path,
        run_dir: Path,
        environment: Dict[str, str],
        label: str,
        timeout: int,
        progress_callback=None,
    ) -> None:
        nonlocal should_fail_metadata
        if label == "driver_discovery":
            raw_rows = [{key: value for key, value in row.items() if key in RAW_FIELDS} for row in discovered]
            _write_csv(Path(environment["BYOVD_DRIVERS_OUTPUT_CSV"]), RAW_FIELDS, raw_rows)
        elif label == "metadata_collection":
            if should_fail_metadata:
                raise DriverInventoryError("simulated metadata stage failure")
            _write_csv(Path(environment["BYOVD_DRIVERS_ENRICHED_OUTPUT_CSV"]), ENRICHED_FIELDS, discovered)

    service._run_stage = run_stage  # type: ignore[method-assign]
    service.fail_metadata = lambda: _set_failure()  # type: ignore[attr-defined]

    def _set_failure() -> None:
        nonlocal should_fail_metadata
        should_fail_metadata = True

    return service


def test_device_scans_are_isolated_and_counts_are_derived_from_records(tmp_path: Path):
    rows_a = [
        _row("RunDrv", "Running", "Yes", "a" * 64),
        _row("StopDrv", "Stopped", "No"),
        _row("SecondStopDrv", "Stopped", "No path", "b" * 64),
    ]
    service_a = _service(tmp_path, DEVICE_A, rows_a)
    service_b = _service(tmp_path, DEVICE_B, [_row("OtherDrv", "Running", "Yes")])

    result_a = service_a.scan_now()
    result_b = service_b.scan_now()
    current_a = service_a.get_inventory()
    current_b = service_b.get_inventory()

    assert result_a["device"]["hostname"] == "DEVICE-A"
    assert result_a["latest_scan"]["status"] == "success"
    assert result_a["last_successful_scan_at"] == result_a["latest_scan"]["completed_at"]
    assert current_a["device"]["windows_build"] == "26100"
    assert current_a["summary"] == {
        "total": 3,
        "running": 1,
        "stopped": 2,
        "missing_paths": 2,
        "hashes_available": 2,
        "hashes_missing": 1,
    }
    assert {row["Name"] for row in current_a["drivers"]} == {"RunDrv", "StopDrv", "SecondStopDrv"}
    assert [row["Name"] for row in current_b["drivers"]] == ["OtherDrv"]
    assert result_a["latest_scan"]["run_id"] != result_b["latest_scan"]["run_id"]


def test_no_scan_does_not_fall_back_to_repository_csv(tmp_path: Path):
    canonical = tmp_path / "driver-discovery" / "output" / "drivers.csv"
    canonical.parent.mkdir(parents=True)
    _write_csv(canonical, RAW_FIELDS, [_row("OtherMachineDrv", "Running", "Yes")])

    inventory = _service(tmp_path).get_inventory()

    assert inventory["scan_status"] == "not_scanned"
    assert inventory["drivers"] == []
    assert inventory["summary"]["total"] == 0
    assert inventory["latest_scan"] is None


def test_failed_scan_preserves_last_successful_inventory(tmp_path: Path):
    service = _service(tmp_path, rows=[_row("LastGoodDrv", "Running", "Yes", "a" * 64)])
    first = service.scan_now()
    service.fail_metadata()

    with pytest.raises(DriverInventoryError, match="simulated metadata stage failure"):
        service.scan_now()

    current = service.get_inventory()
    assert current["scan_status"] == "failed"
    assert current["error"] == "simulated metadata stage failure"
    assert current["latest_scan"]["run_id"] == first["latest_scan"]["run_id"]
    assert current["last_successful_scan_at"] == first["last_successful_scan_at"]
    assert [row["Name"] for row in current["drivers"]] == ["LastGoodDrv"]


def test_cancelled_scan_preserves_last_successful_inventory(tmp_path: Path):
    service = _service(tmp_path, rows=[_row("LastGoodDrv", "Running", "Yes", "a" * 64)])
    first = service.scan_now()
    original_run_stage = service._run_stage

    def cancel_metadata(script, run_dir, environment, label, timeout, progress_callback=None):
        if label == "metadata_collection":
            raise DriverScanCancelled("metadata_collection was cancelled by the user.")
        return original_run_stage(script, run_dir, environment, label, timeout, progress_callback)

    service._run_stage = cancel_metadata  # type: ignore[method-assign]
    with pytest.raises(DriverScanCancelled, match="cancelled by the user"):
        service.scan_now()

    current = service.get_inventory()
    assert current["scan_status"] == "cancelled"
    assert current["latest_scan"]["run_id"] == first["latest_scan"]["run_id"]
    assert [row["Name"] for row in current["drivers"]] == ["LastGoodDrv"]


def test_duplicate_simultaneous_scans_are_rejected(tmp_path: Path):
    service = _service(tmp_path)
    started = threading.Event()
    release = threading.Event()
    errors = []

    def blocking_stage(script, run_dir, environment, label, timeout, progress_callback=None):
        if label == "driver_discovery":
            raw_rows = [{key: value for key, value in _row("ConcurrentDrv", "Running", "Yes").items() if key in RAW_FIELDS}]
            _write_csv(Path(environment["BYOVD_DRIVERS_OUTPUT_CSV"]), RAW_FIELDS, raw_rows)
            started.set()
            release.wait(timeout=5)
        elif label == "metadata_collection":
            _write_csv(
                Path(environment["BYOVD_DRIVERS_ENRICHED_OUTPUT_CSV"]),
                ENRICHED_FIELDS,
                [_row("ConcurrentDrv", "Running", "Yes", "a" * 64)],
            )

    service._run_stage = blocking_stage  # type: ignore[method-assign]

    def run_scan():
        try:
            service.scan_now()
        except Exception as error:
            errors.append(error)

    worker = threading.Thread(target=run_scan)
    worker.start()
    assert started.wait(timeout=5)
    with pytest.raises(DriverScanInProgress):
        service.scan_now()
    release.set()
    worker.join(timeout=5)

    assert not worker.is_alive()
    assert errors == []


def test_scan_stage_timeout_kills_process_tree_and_fails(tmp_path: Path, monkeypatch):
    service = DeviceDriverInventoryService(
        project_root=tmp_path,
        platform_name="win32",
        device_info_provider=lambda: dict(DEVICE_A),
    )

    class HangingProcess:
        pid = 1234
        returncode = None
        terminated = False

        def poll(self):
            return self.returncode

        def communicate(self, timeout=None):
            if timeout is not None and not self.terminated:
                raise subprocess.TimeoutExpired("stage.py", timeout)
            return "", ""

        def terminate(self):
            self.terminated = True
            self.returncode = -15

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.terminated = True
            self.returncode = -9

    process = HangingProcess()
    taskkill_calls = []
    popen_calls = []

    def create_process(*args, **kwargs):
        popen_calls.append({"command": args[0], **kwargs})
        return process

    monkeypatch.setattr("app.services.device_driver_inventory.subprocess.Popen", create_process)
    monkeypatch.setattr(
        "app.services.device_driver_inventory.subprocess.run",
        lambda command, **kwargs: taskkill_calls.append(command),
    )
    run_dir = tmp_path / "run"
    (run_dir / "logs").mkdir(parents=True)

    with pytest.raises(DriverInventoryError, match="timed out"):
        service._run_stage(tmp_path / "stage.py", run_dir, {}, "metadata_collection", 0)

    assert process.terminated
    if os.name == "nt":
        assert taskkill_calls and taskkill_calls[0][:4] == ["taskkill.exe", "/PID", "1234", "/T"]
    else:
        assert taskkill_calls == []
    popen_options = popen_calls[0]
    assert popen_options["stdout"] == subprocess.PIPE
    assert popen_options["stderr"] == subprocess.PIPE
    assert popen_options["command"] == [sys.executable, str(tmp_path / "stage.py")]
    assert (run_dir / "logs" / "metadata_collection.stdout.log").is_file()


def test_scan_stage_keyboard_interrupt_is_cancelled_and_cleaned_up(tmp_path: Path, monkeypatch):
    service = DeviceDriverInventoryService(
        project_root=tmp_path,
        platform_name="win32",
        device_info_provider=lambda: dict(DEVICE_A),
    )

    class InterruptedProcess:
        pid = 1235
        returncode = None
        terminated = False

        def poll(self):
            return self.returncode

        def communicate(self, timeout=None):
            if not self.terminated:
                raise KeyboardInterrupt
            return "", ""

        def terminate(self):
            self.terminated = True
            self.returncode = -15

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.terminated = True
            self.returncode = -9

    process = InterruptedProcess()
    monkeypatch.setattr("app.services.device_driver_inventory.subprocess.Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr("app.services.device_driver_inventory.subprocess.run", lambda *args, **kwargs: None)
    run_dir = tmp_path / "run"
    (run_dir / "logs").mkdir(parents=True)

    with pytest.raises(DriverScanCancelled, match="interrupted and cancelled"):
        service._run_stage(tmp_path / "stage.py", run_dir, {}, "metadata_collection", 30)

    assert process.terminated


def test_cancel_request_stops_active_stage_and_child_processes(tmp_path: Path, monkeypatch):
    service = DeviceDriverInventoryService(
        project_root=tmp_path,
        platform_name="win32",
        device_info_provider=lambda: dict(DEVICE_A),
    )

    class ActiveProcess:
        pid = 1236
        returncode = None
        terminated = False

        def poll(self):
            return self.returncode

        def communicate(self, timeout=None):
            if not self.terminated:
                raise subprocess.TimeoutExpired("stage.py", timeout)
            return "", ""

        def terminate(self):
            self.terminated = True
            self.returncode = -15

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.terminated = True
            self.returncode = -9

    process = ActiveProcess()
    monkeypatch.setattr("app.services.device_driver_inventory.subprocess.Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr("app.services.device_driver_inventory.subprocess.run", lambda *args, **kwargs: None)
    run_dir = tmp_path / "run"
    (run_dir / "logs").mkdir(parents=True)
    service._scan_lock.acquire()
    service._cancel_file = run_dir / "cancel.requested"
    try:
        result = service.request_cancel()
        with pytest.raises(DriverScanCancelled, match="cancelled by the user"):
            service._run_stage(tmp_path / "stage.py", run_dir, {}, "metadata_collection", 30)
    finally:
        service._cancel_file = None
        service._scan_lock.release()

    assert result["cancel_requested"] is True
    assert process.terminated
    assert (run_dir / "cancel.requested").is_file()


def test_windows_control_c_exit_is_reported_as_cancelled(tmp_path: Path, monkeypatch):
    service = DeviceDriverInventoryService(
        project_root=tmp_path,
        platform_name="win32",
        device_info_provider=lambda: dict(DEVICE_A),
    )

    class InterruptedProcess:
        pid = 1237
        returncode = 3221225786

        def poll(self):
            return self.returncode

        def communicate(self, timeout=None):
            return "", ""

    monkeypatch.setattr(
        "app.services.device_driver_inventory.subprocess.Popen",
        lambda *args, **kwargs: InterruptedProcess(),
    )
    run_dir = tmp_path / "run"
    (run_dir / "logs").mkdir(parents=True)

    with pytest.raises(DriverScanCancelled, match="exit code 3221225786"):
        service._run_stage(tmp_path / "stage.py", run_dir, {}, "metadata_collection", 30)


def test_empty_completed_scan_is_distinct_from_never_scanned(tmp_path: Path):
    service = _service(tmp_path, rows=[])

    result = service.scan_now()

    assert result["scan_status"] == "success"
    assert result["latest_scan"]["completed_at"]
    assert result["summary"]["total"] == 0
    assert result["drivers"] == []


def test_api_serves_local_inventory_and_scans_only_on_windows(tmp_path: Path, monkeypatch):
    service = _service(tmp_path, rows=[_row("ApiDrv", "Stopped", "Yes", "a" * 64)])
    monkeypatch.setattr(drivers_route, "device_driver_inventory_service", service)
    client = TestClient(app)

    scanned = client.post("/api/drivers/scan")
    page = client.get("/api/drivers?page_size=10")
    inventory = client.get("/api/drivers/inventory")
    exported = client.get("/api/drivers/inventory/export")
    cancelled = client.post("/api/drivers/scan/cancel")

    assert scanned.status_code == 200
    assert scanned.json()["device"]["hostname"] == "DEVICE-A"
    assert page.status_code == 200
    assert page.json()["items"][0]["Name"] == "ApiDrv"
    assert page.json()["summary"]["stopped"] == 1
    assert inventory.json()["drivers"][0]["CompanyName"] == "Research Test"
    assert "ApiDrv" in exported.text
    assert cancelled.status_code == 200
    assert cancelled.json()["cancel_requested"] is False


def test_non_windows_backend_explains_discovery_is_unavailable(tmp_path: Path, monkeypatch):
    service = DeviceDriverInventoryService(
        project_root=tmp_path,
        platform_name="darwin",
        device_info_provider=lambda: pytest.fail("Windows identity must not be queried on macOS"),
    )
    monkeypatch.setattr(drivers_route, "device_driver_inventory_service", service)
    client = TestClient(app)

    inventory = client.get("/api/drivers")
    scan = client.post("/api/drivers/scan")

    assert inventory.status_code == 200
    assert inventory.json()["scan_status"] == "unsupported"
    assert inventory.json()["items"] == []
    assert "not running on Windows" in inventory.json()["error"]
    assert scan.status_code == 503
    assert "not running on Windows" in scan.json()["detail"]
