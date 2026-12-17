from __future__ import annotations

import csv
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List, Optional

import pandas as pd

from app.config import DATA_SOURCES, SOURCE_META

SOURCE_STALE_AFTER_DAYS = 30


def _clean_str(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, float) and pd.isna(v):
        return ""
    s = str(v)
    if s.lower() == "nan":
        return ""
    return s.strip()


def _norm_hash(v: Any) -> str:
    return re.sub(r"\s+", "", _clean_str(v)).lower()


def _is_missing_hash(v: Any) -> bool:
    h = _norm_hash(v)
    return h in {"", "missing_or_invalid_sha256", "n/a", "na", "none", "null", "unknown"}


@dataclass
class SourceState:
    key: str
    label: str
    group: str
    path: Path
    exists: bool = False
    available: bool = False
    row_count: int = 0
    columns: List[str] = field(default_factory=list)
    last_modified: Optional[str] = None
    error: Optional[str] = None
    error_code: Optional[str] = None
    df: pd.DataFrame = field(default_factory=pd.DataFrame)


class DataStore:
    def __init__(self) -> None:
        self._lock = RLock()
        self._sources: Dict[str, SourceState] = {}
        self._last_refreshed: Optional[str] = None
        self._monitoring_run: Optional[Dict[str, Any]] = None
        self.refresh()

    @property
    def last_refreshed(self) -> Optional[str]:
        return self._last_refreshed

    @property
    def monitoring_run(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._monitoring_run) if self._monitoring_run else None

    def refresh(
        self,
        source_paths: Optional[Dict[str, Path]] = None,
        monitoring_run: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, SourceState]:
        with self._lock:
            sources: Dict[str, SourceState] = {}
            for key, path in DATA_SOURCES.items():
                path = (source_paths or {}).get(key, path)
                label, group = SOURCE_META.get(key, (key, "other"))
                state = SourceState(key=key, label=label, group=group, path=path)
                try:
                    stat = path.stat()
                    state.exists = True
                except FileNotFoundError:
                    state.error = "File not found"
                    state.error_code = "MISSING"
                    sources[key] = state
                    continue
                except OSError as e:
                    state.exists = True
                    state.error = f"Failed to read CSV: {e.__class__.__name__}"
                    state.error_code = "UNREADABLE"
                    sources[key] = state
                    continue
                try:
                    state.last_modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
                    with path.open("r", encoding="utf-8-sig", newline="") as stream:
                        reader = csv.reader(stream)
                        headers = next(reader, None)
                        if not headers:
                            raise ValueError("CSV has no header")
                        normalized_headers = [str(column).strip().lstrip("\ufeff") for column in headers]
                        if (
                            any(not column for column in normalized_headers)
                            or len(set(normalized_headers)) != len(normalized_headers)
                        ):
                            raise ValueError("CSV has blank or duplicate headers")
                        if key == "duplicate_driver_cve_records" and not {
                            "DriverSHA256",
                            "CVE_ID",
                            "RecordCount",
                        }.issubset(normalized_headers):
                            raise ValueError("Duplicate-record CSV is missing required columns")
                        if any(row and len(row) != len(headers) for row in reader):
                            raise ValueError("CSV contains rows with inconsistent column counts")
                    # Read as strings; preserve empty; avoid NaN surprises.
                    df = pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8-sig")
                    # normalize column names (strip BOM/whitespace)
                    df.columns = [str(c).strip().lstrip("\ufeff") for c in df.columns]
                    # trim cell whitespace
                    for c in df.columns:
                        df[c] = df[c].map(_clean_str)

                    # Derived source: missing SHA256 hashes from driver inventory.
                    # This avoids mislabeling duplicate-record outputs as missing-hash data.
                    if key == "missing_hashes":
                        sha_col = "SHA256" if "SHA256" in df.columns else ("DriverSHA256" if "DriverSHA256" in df.columns else None)
                        if sha_col is None:
                            state.error = "Required hash column not found (expected SHA256 or DriverSHA256)"
                            state.error_code = "INVALID_FORMAT"
                            state.df = pd.DataFrame()
                            sources[key] = state
                            continue
                        missing_mask = df[sha_col].map(_is_missing_hash)
                        df = df.loc[missing_mask].copy()
                        # Keep a clear, minimal schema while preserving available identity fields.
                        preferred = [c for c in ["Name", "DisplayName", "CompanyName", "ProductName", "OriginalFilename", "FileVersion", "PathName", "ResolvedPath", "PathExists", "State", "SignatureStatus", "SignerSubject", sha_col] if c in df.columns]
                        if preferred:
                            df = df[preferred]
                        # Normalize missing hash representation for display consistency.
                        df[sha_col] = df[sha_col].map(lambda v: "" if _is_missing_hash(v) else _clean_str(v))
                        state.available = True
                        state.row_count = len(df)
                        state.columns = list(df.columns)
                        state.error = None
                        state.error_code = None
                        state.df = df
                        sources[key] = state
                        continue

                    state.df = df
                    state.available = True
                    state.row_count = len(df)
                    state.columns = list(df.columns)
                except (ValueError, csv.Error, pd.errors.EmptyDataError, pd.errors.ParserError) as e:
                    state.error = f"Invalid CSV format: {e.__class__.__name__}"
                    state.error_code = "INVALID_FORMAT"
                    state.df = pd.DataFrame()
                except (OSError, UnicodeError) as e:
                    state.error = f"Failed to read CSV: {e.__class__.__name__}"
                    state.error_code = "UNREADABLE"
                    state.df = pd.DataFrame()
                except Exception as e:  # noqa: BLE001
                    state.error = f"Failed to read CSV: {e.__class__.__name__}"
                    state.error_code = "UNREADABLE"
                    state.df = pd.DataFrame()
                sources[key] = state
            if source_paths and any(not source.available for source in sources.values()):
                return self._sources
            self._sources = sources
            self._monitoring_run = dict(monitoring_run) if monitoring_run else None
            self._last_refreshed = datetime.now(tz=timezone.utc).isoformat()
            return self._sources

    def get(self, key: str) -> SourceState:
        with self._lock:
            return self._sources[key]

    def df(self, key: str) -> pd.DataFrame:
        st = self.get(key)
        return st.df.copy() if st.available else pd.DataFrame()

    def status_list(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            analysis_executed_at = None
            if self._monitoring_run:
                analysis_executed_at = (
                    self._monitoring_run.get("scan_time")
                    or self._monitoring_run.get("ended_at")
                    or self._monitoring_run.get("completed_at")
                )
            for key in DATA_SOURCES:
                st = self._sources[key]
                stale = False
                if st.available and st.last_modified:
                    try:
                        modified_at = datetime.fromisoformat(st.last_modified.replace("Z", "+00:00"))
                        age = datetime.now(tz=timezone.utc) - modified_at
                        stale = age.total_seconds() > SOURCE_STALE_AFTER_DAYS * 86400
                    except ValueError:
                        stale = False
                if not st.exists:
                    health_state = "MISSING"
                    status_message = "Source file missing."
                elif not st.available:
                    health_state = st.error_code or "UNREADABLE"
                    status_message = (
                        "Invalid source format."
                        if health_state == "INVALID_FORMAT"
                        else "Unable to read source."
                    )
                elif st.row_count == 0:
                    health_state = "AVAILABLE_EMPTY"
                    status_message = (
                        "No duplicate driver-CVE pairs were recorded."
                        if st.key == "duplicate_driver_cve_records"
                        else "Available · 0 records"
                    )
                elif stale:
                    health_state = "STALE"
                    status_message = "Source data may be stale."
                else:
                    health_state = "AVAILABLE_WITH_RECORDS"
                    status_message = f"Available · {st.row_count} records"
                out.append({
                    "key": st.key,
                    "label": st.label,
                    "group": st.group,
                    "filename": st.path.name,
                    "exists": st.exists,
                    "available": st.available,
                    "health_state": health_state,
                    "status_message": status_message,
                    "row_count": st.row_count,
                    "columns": st.columns,
                    "last_modified": st.last_modified,
                    "analysis_executed_at": analysis_executed_at,
                    "stale": stale,
                    "error": st.error,
                })
            return out

    def warnings(self) -> List[Dict[str, Any]]:
        warns: List[Dict[str, Any]] = []
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for source in self.status_list():
            path = os.path.normcase(os.path.abspath(str(self._sources[source["key"]].path)))
            grouped.setdefault(path, []).append(source)
        for sources in grouped.values():
            s = next(
                (source for source in sources if source["key"] == "missing_hashes" and source["row_count"] == 0),
                sources[0],
            )
            context = {"source": s["key"], "filename": s["filename"]}
            if s["health_state"] == "MISSING":
                warns.append({
                    "level": "warning",
                    "code": "MISSING_SOURCE",
                    "message": "Source file missing.",
                    "context": context,
                })
            elif s["health_state"] == "UNREADABLE":
                warns.append({
                    "level": "error",
                    "code": "UNREADABLE_SOURCE",
                    "message": "Unable to read source.",
                    "context": context,
                })
            elif s["health_state"] == "INVALID_FORMAT":
                warns.append({
                    "level": "error",
                    "code": "INVALID_FORMAT",
                    "message": "Invalid source format.",
                    "context": context,
                })
            elif s["stale"]:
                warns.append({
                    "level": "warning",
                    "code": "STALE_SOURCE",
                    "message": "Source data may be stale.",
                    "context": context,
                })
            elif s["health_state"] == "AVAILABLE_EMPTY":
                if s["key"] == "missing_hashes":
                    warns.append({
                        "level": "info",
                        "code": "NO_MISSING_HASHES",
                        "message": "No missing hashes found. All driver records contain a SHA256 value.",
                        "context": context,
                    })
                elif s["key"] == "duplicate_driver_cve_records":
                    warns.append({
                        "level": "info",
                        "code": "NO_DUPLICATE_DRIVER_CVE_PAIRS",
                        "message": "No duplicate driver-CVE pairs were recorded.",
                        "context": context,
                    })
                else:
                    warns.append({
                        "level": "info",
                        "code": "AVAILABLE_EMPTY",
                        "message": "Available · 0 records",
                        "context": context,
                    })
        return warns


store = DataStore()


def safe_int(v: Any, default: int = 0) -> int:
    try:
        s = _clean_str(v)
        if s == "":
            return default
        return int(float(s))
    except Exception:
        return default


def safe_float(v: Any) -> Optional[float]:
    try:
        s = _clean_str(v)
        if s == "":
            return None
        return float(s)
    except Exception:
        return None


def is_missing_hash(v: Any) -> bool:
    return _is_missing_hash(v)


def norm_hash(v: Any) -> str:
    return _norm_hash(v)


def norm_name(v: Any) -> str:
    return _clean_str(v).lower()


def df_records(df: pd.DataFrame) -> List[Dict[str, Any]]:
    if df.empty:
        return []
    # replace NaN just in case
    return df.fillna("").to_dict(orient="records")
