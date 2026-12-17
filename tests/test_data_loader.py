from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services import data_loader
from app.schemas.response_models import DataSourceStatus


@pytest.fixture
def store_for_csv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    source = tmp_path / "source.csv"
    monkeypatch.setattr(data_loader, "DATA_SOURCES", {"source": source})
    monkeypatch.setattr(data_loader, "SOURCE_META", {"source": ("Test source", "csv")})
    return data_loader.DataStore(), source


def _status(store: data_loader.DataStore) -> dict:
    return store.status_list()[0]


def test_existing_csv_with_records_is_available(store_for_csv):
    store, source = store_for_csv
    source.write_text("Name,SHA256\nExample.sys,abc\n", encoding="utf-8")

    store.refresh()

    assert _status(store)["health_state"] == "AVAILABLE_WITH_RECORDS"
    assert _status(store)["row_count"] == 1
    assert _status(store)["filename"] == "source.csv"


def test_header_only_csv_is_available_empty(store_for_csv):
    store, source = store_for_csv
    source.write_text("DriverSHA256,CVE_ID,RecordCount\n", encoding="utf-8")

    store.refresh()

    assert _status(store)["health_state"] == "AVAILABLE_EMPTY"
    assert _status(store)["available"] is True
    assert _status(store)["row_count"] == 0


def test_empty_csv_file_is_invalid_format(store_for_csv):
    store, source = store_for_csv
    source.write_bytes(b"")

    store.refresh()

    assert _status(store)["exists"] is True
    assert _status(store)["health_state"] == "INVALID_FORMAT"
    assert _status(store)["available"] is False


def test_missing_csv_is_distinct_from_empty_csv(store_for_csv):
    store, _ = store_for_csv

    store.refresh()

    assert _status(store)["exists"] is False
    assert _status(store)["health_state"] == "MISSING"
    assert store.warnings()[0]["message"] == "Source file missing."


def test_unreadable_csv_is_not_reported_as_empty(store_for_csv, monkeypatch):
    store, source = store_for_csv
    source.write_text("Name,SHA256\nExample.sys,abc\n", encoding="utf-8")
    read_csv = pd.read_csv

    def deny_read(*args, **kwargs):
        if Path(args[0]) == source:
            raise PermissionError("access denied")
        return read_csv(*args, **kwargs)

    monkeypatch.setattr(pd, "read_csv", deny_read)
    store.refresh()

    assert _status(store)["health_state"] == "UNREADABLE"
    assert _status(store)["available"] is False
    assert store.warnings()[0]["code"] == "UNREADABLE_SOURCE"


@pytest.mark.parametrize(
    "content",
    [
        "Name,,SHA256\n",
        "Name,SHA256,Name\n",
        "Name,SHA256\nExample.sys\n",
    ],
)
def test_invalid_headers_and_rows_are_invalid_format(store_for_csv, content):
    store, source = store_for_csv
    source.write_text(content, encoding="utf-8")

    store.refresh()

    assert _status(store)["health_state"] == "INVALID_FORMAT"
    assert _status(store)["available"] is False


def test_duplicate_csv_requires_its_expected_headers(tmp_path, monkeypatch):
    source = tmp_path / "duplicate_driver_cve_records.csv"
    source.write_text("DriverSHA256,CVE_ID\n", encoding="utf-8")
    monkeypatch.setattr(data_loader, "DATA_SOURCES", {"duplicate_driver_cve_records": source})
    monkeypatch.setattr(
        data_loader,
        "SOURCE_META",
        {"duplicate_driver_cve_records": ("Duplicate Driver-CVE Records", "csv")},
    )
    store = data_loader.DataStore()

    assert _status(store)["health_state"] == "INVALID_FORMAT"


def test_old_source_file_is_stale(store_for_csv):
    store, source = store_for_csv
    source.write_text("Name,SHA256\nExample.sys,abc\n", encoding="utf-8")
    old_time = source.stat().st_mtime - 31 * 86400
    os.utime(source, (old_time, old_time))

    store.refresh()

    assert _status(store)["health_state"] == "STALE"
    assert any(item["code"] == "STALE_SOURCE" for item in store.warnings())


def test_old_valid_empty_source_remains_available_empty(store_for_csv):
    store, source = store_for_csv
    source.write_text("Name,SHA256\n", encoding="utf-8")
    old_time = source.stat().st_mtime - 31 * 86400
    os.utime(source, (old_time, old_time))

    store.refresh()

    assert _status(store)["health_state"] == "AVAILABLE_EMPTY"
    assert _status(store)["stale"] is True
    assert any(item["code"] == "STALE_SOURCE" for item in store.warnings())


def test_duplicate_warnings_are_emitted_once_per_file(tmp_path, monkeypatch):
    source = tmp_path / "shared.csv"
    source.write_text("Name,SHA256\n", encoding="utf-8")
    monkeypatch.setattr(data_loader, "DATA_SOURCES", {"first": source, "second": source})
    monkeypatch.setattr(
        data_loader,
        "SOURCE_META",
        {"first": ("First source", "csv"), "second": ("Second source", "csv")},
    )
    store = data_loader.DataStore()

    assert len(store.warnings()) == 1


def test_duplicate_driver_cve_empty_source_has_specific_information(monkeypatch, tmp_path):
    source = tmp_path / "duplicate_driver_cve_records.csv"
    source.write_text("DriverSHA256,CVE_ID,RecordCount\n", encoding="utf-8")
    monkeypatch.setattr(data_loader, "DATA_SOURCES", {"duplicate_driver_cve_records": source})
    monkeypatch.setattr(
        data_loader,
        "SOURCE_META",
        {"duplicate_driver_cve_records": ("Duplicate Driver-CVE Records", "csv")},
    )
    store = data_loader.DataStore()

    status = _status(store)
    warnings = store.warnings()
    parsed_status = DataSourceStatus.model_validate(status)
    assert status["health_state"] == "AVAILABLE_EMPTY"
    assert status["status_message"] == "No duplicate driver-CVE pairs were recorded."
    assert parsed_status.health_state == "AVAILABLE_EMPTY"
    assert [warning["code"] for warning in warnings] == ["NO_DUPLICATE_DRIVER_CVE_PAIRS"]
    assert all(warning["code"] != "EMPTY_SOURCE" for warning in warnings)
