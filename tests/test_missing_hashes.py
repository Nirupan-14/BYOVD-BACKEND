from __future__ import annotations

import csv
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.data_loader import DataStore


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _make_store(monkeypatch, sources: dict[str, Path]) -> DataStore:
    import app.services.data_loader as data_loader

    monkeypatch.setattr(data_loader, "DATA_SOURCES", sources)
    monkeypatch.setattr(data_loader, "SOURCE_META", {k: (k, "csv") for k in sources})
    return DataStore()


def test_missing_hashes_detects_missing_and_invalid_sha256(monkeypatch, tmp_path: Path):
    src = tmp_path / "drivers.csv"
    _write_csv(
        src,
        ["Name", "SHA256", "PathName"],
        [
            {"Name": "valid", "SHA256": "A" * 64, "PathName": "C:/valid.sys"},
            {"Name": "empty", "SHA256": "", "PathName": "C:/empty.sys"},
            {"Name": "missing_marker", "SHA256": "MISSING_OR_INVALID_SHA256", "PathName": "C:/marker.sys"},
            {"Name": "na", "SHA256": "N/A", "PathName": "C:/na.sys"},
        ],
    )
    store = _make_store(monkeypatch, {"missing_hashes": src})

    status = {s["key"]: s for s in store.status_list()}["missing_hashes"]
    df = store.df("missing_hashes")

    assert status["available"] is True
    assert status["row_count"] == 3
    assert df["Name"].tolist() == ["empty", "missing_marker", "na"]
    assert df["SHA256"].tolist() == ["", "", ""]


def test_missing_hashes_zero_when_all_hashes_valid(monkeypatch, tmp_path: Path):
    src = tmp_path / "drivers.csv"
    _write_csv(
        src,
        ["Name", "SHA256"],
        [
            {"Name": "a", "SHA256": "A" * 64},
            {"Name": "b", "SHA256": "b" * 64},
        ],
    )
    store = _make_store(monkeypatch, {"missing_hashes": src})

    status = {s["key"]: s for s in store.status_list()}["missing_hashes"]
    warnings = store.warnings()

    assert status["available"] is True
    assert status["row_count"] == 0
    assert store.df("missing_hashes").empty
    assert any(w["code"] == "NO_MISSING_HASHES" for w in warnings)
    assert not any(w["code"] == "EMPTY_SOURCE" and w.get("context", {}).get("source") == "missing_hashes" for w in warnings)


def test_missing_hashes_empty_csv(monkeypatch, tmp_path: Path):
    src = tmp_path / "drivers.csv"
    _write_csv(src, ["Name", "SHA256"], [])
    store = _make_store(monkeypatch, {"missing_hashes": src})

    status = {s["key"]: s for s in store.status_list()}["missing_hashes"]
    assert status["available"] is True
    assert status["row_count"] == 0
    assert store.df("missing_hashes").empty
    assert any(w["code"] == "NO_MISSING_HASHES" for w in store.warnings())


def test_missing_hashes_missing_hash_column(monkeypatch, tmp_path: Path):
    src = tmp_path / "drivers.csv"
    _write_csv(src, ["Name", "PathName"], [{"Name": "x", "PathName": "C:/x.sys"}])
    store = _make_store(monkeypatch, {"missing_hashes": src})

    status = {s["key"]: s for s in store.status_list()}["missing_hashes"]
    assert status["available"] is False
    assert status["row_count"] == 0
    assert "hash column" in (status["error"] or "").lower()
    assert store.df("missing_hashes").empty


def test_missing_hashes_incorrect_csv_path(monkeypatch, tmp_path: Path):
    missing = tmp_path / "nope.csv"
    store = _make_store(monkeypatch, {"missing_hashes": missing})

    status = {s["key"]: s for s in store.status_list()}["missing_hashes"]
    assert status["available"] is False
    assert status["error"] == "File not found"
    assert any(w["code"] == "MISSING_SOURCE" and w.get("context", {}).get("source") == "missing_hashes" for w in store.warnings())
