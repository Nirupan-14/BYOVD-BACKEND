from __future__ import annotations

import base64
import importlib.util
import io
import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = PROJECT_ROOT / "vulnerability-analysis" / "metadata" / "metadata_collector.py"
SPEC = importlib.util.spec_from_file_location("metadata_collector_under_test", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
metadata = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = metadata
SPEC.loader.exec_module(metadata)


def _record(**overrides: str) -> str:
    data = {
        "FileVersion": "1.2.3.4",
        "ProductVersion": "1.2.3.4",
        "CompanyName": "Research Test",
        "ProductName": "Test Product",
        "OriginalFilename": "driver.sys",
        "SignatureStatus": "Valid",
        "SignerSubject": "CN=Research Test",
        "Thumbprint": "ABC123",
        "MetadataError": "",
    }
    data.update(overrides)
    payload = base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")
    return payload + "\n"


def _read_paths(process: "FakePopen") -> List[str]:
    return json.loads(base64.b64decode(process.stdin.getvalue()).decode("utf-8"))


class FakePopen:
    def __init__(
        self,
        command: List[str],
        *,
        stdout: str = "",
        stderr: str = "",
        return_code: int | None = 0,
        wait_error: BaseException | None = None,
        **kwargs: Any,
    ) -> None:
        self.command = command
        self.kwargs = kwargs
        self.stdin = CapturedInput()
        self.stdout = io.StringIO(stdout)
        self.stderr = io.StringIO(stderr)
        self.returncode = return_code
        self.wait_error = wait_error
        self.pid = 1234
        self.terminated = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.wait_error is not None:
            error, self.wait_error = self.wait_error, None
            raise error
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.terminated = True
        self.returncode = -9


class CapturedInput(io.StringIO):
    def close(self):
        self.saved_value = self.getvalue()
        super().close()

    def getvalue(self):
        if self.closed:
            return self.saved_value
        return super().getvalue()


def test_normal_metadata_collection_preserves_all_existing_fields(monkeypatch):
    process = FakePopen([], stdout=_record())
    monkeypatch.setattr(
        metadata.subprocess,
        "Popen",
        lambda command, **kwargs: (setattr(process, "command", command) or process),
    )

    result = metadata.collect_file_metadata(r"C:\Windows\System32\drivers\test.sys")

    assert result == {
        "FileVersion": "1.2.3.4",
        "ProductVersion": "1.2.3.4",
        "CompanyName": "Research Test",
        "ProductName": "Test Product",
        "OriginalFilename": "driver.sys",
        "SignatureStatus": "Valid",
        "SignerSubject": "CN=Research Test",
        "Thumbprint": "ABC123",
        "MetadataError": "",
    }
    assert process.command[:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    assert _read_paths(process) == [r"C:\Windows\System32\drivers\test.sys"]


def test_missing_and_invalid_driver_paths_are_recorded_without_aborting(monkeypatch):
    process = FakePopen(
        [],
        stdout=_record(MetadataError="Driver file is missing.") + _record(MetadataError="Invalid path."),
    )
    monkeypatch.setattr(metadata.subprocess, "Popen", lambda command, **kwargs: process)

    records = metadata.collect_file_metadata_batch(["C:\\missing.sys", "\0invalid"])

    assert records[0]["MetadataError"] == "Driver file is missing."
    assert records[1]["MetadataError"] == "Invalid path."
    assert process.returncode == 0


def test_inaccessible_file_is_a_partial_metadata_error(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(metadata, "_calculate_sha256", lambda _: ("", "Access is denied."))
    monkeypatch.setattr(
        metadata,
        "collect_file_metadata_batch",
        lambda paths, on_result=None, **kwargs: (
            on_result(0, {"MetadataError": ""}) if on_result else None
        ) or [{"MetadataError": ""}],
    )

    result = metadata.enrich_driver_records([{"Name": "DeniedDrv", "ResolvedPath": str(tmp_path / "denied.sys")}])

    assert result[0]["SHA256"] == ""
    assert result[0]["MetadataError"] == "Access is denied."
    assert result[0]["SignatureStatus"] == ""


def test_powerShell_timeout_terminates_process_and_raises(monkeypatch):
    process = FakePopen(
        [],
        stdout=_record(),
        return_code=None,
        wait_error=subprocess.TimeoutExpired("powershell.exe", 0.01),
    )
    monkeypatch.setattr(metadata.subprocess, "Popen", lambda command, **kwargs: process)

    with pytest.raises(metadata.MetadataCollectionError, match="timed out"):
        metadata.collect_file_metadata_batch(["C:\\driver.sys"], timeout_seconds=0.01)

    assert process.terminated


def test_nonzero_powershell_exit_is_not_reported_as_success(monkeypatch):
    process = FakePopen([], stdout=_record(), stderr="PowerShell failed", return_code=7)
    monkeypatch.setattr(metadata.subprocess, "Popen", lambda command, **kwargs: process)

    with pytest.raises(metadata.MetadataCollectionError, match="exited with code 7.*PowerShell failed"):
        metadata.collect_file_metadata_batch(["C:\\driver.sys"])


def test_keyboard_interrupt_cleans_up_powershell_and_propagates(monkeypatch):
    process = FakePopen([], stdout=_record(), return_code=None, wait_error=KeyboardInterrupt())
    monkeypatch.setattr(metadata.subprocess, "Popen", lambda command, **kwargs: process)

    with pytest.raises(KeyboardInterrupt):
        metadata.collect_file_metadata_batch(["C:\\driver.sys"])

    assert process.terminated


def test_explicit_cancellation_cleans_up_powershell(monkeypatch):
    process = FakePopen([], stdout="", return_code=None)
    cancel_event = threading.Event()
    cancel_event.set()
    monkeypatch.setattr(metadata.subprocess, "Popen", lambda command, **kwargs: process)

    with pytest.raises(metadata.MetadataCollectionCancelled):
        metadata.collect_file_metadata_batch(["C:\\driver.sys"], cancel_event=cancel_event)

    assert process.terminated


def test_437_records_are_collected_in_one_powershell_process(monkeypatch, tmp_path: Path):
    drivers = [
        {"Name": f"Driver{index:03d}", "ResolvedPath": f"C:\\drivers\\Driver{index:03d}.sys"}
        for index in range(437)
    ]
    output = "".join(_record() for _ in drivers)
    process = FakePopen([], stdout=output)
    processes = []

    def start_process(command, **kwargs):
        process.command = command
        processes.append(process)
        return process

    monkeypatch.setattr(metadata.subprocess, "Popen", start_process)
    monkeypatch.setattr(metadata, "_calculate_sha256", lambda _: ("a" * 64, None))
    monkeypatch.setattr(metadata, "PROGRESS_FILE", tmp_path / "metadata_progress.json")

    enriched = metadata.enrich_driver_records(drivers)

    assert len(processes) == 1
    assert len(_read_paths(process)) == 437
    assert len(enriched) == 437
    assert all(row["SHA256"] == "a" * 64 for row in enriched)
    progress = json.loads((tmp_path / "metadata_progress.json").read_text(encoding="utf-8"))
    assert progress["drivers_processed"] == 437
    assert progress["metadata_successful"] == 437
    assert progress["metadata_errors"] == 0


def test_metadata_progress_counts_partial_failures(monkeypatch, tmp_path: Path):
    drivers = [
        {"Name": "GoodDrv", "ResolvedPath": "C:\\good.sys"},
        {"Name": "MissingDrv", "ResolvedPath": ""},
    ]
    monkeypatch.setattr(metadata, "_calculate_sha256", lambda path: ("a" * 64, None) if path else ("", "Driver path is missing."))
    monkeypatch.setattr(
        metadata,
        "collect_file_metadata_batch",
        lambda paths, on_result=None, **kwargs: (
            on_result(0, {"MetadataError": ""}),
            on_result(1, {"MetadataError": "Driver path is missing."}),
        ) and [],
    )
    monkeypatch.setattr(metadata, "PROGRESS_FILE", tmp_path / "metadata_progress.json")

    enriched = metadata.enrich_driver_records(drivers)
    progress = json.loads((tmp_path / "metadata_progress.json").read_text(encoding="utf-8"))

    assert len(enriched) == 2
    assert enriched[1]["MetadataError"] == "Driver path is missing."
    assert progress["drivers_processed"] == 2
    assert progress["metadata_successful"] == 1
    assert progress["metadata_errors"] == 1
