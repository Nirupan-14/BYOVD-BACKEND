from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import csv

from app.services.analytics import get_driver, list_blocklist, list_cves, list_drivers, list_evidence, list_risk, overview
from app.services.alert_service import alert_service
from app.services.comparison_service import ComparisonService
from app.services.data_loader import df_records, is_missing_hash, store
from monitoring.config import MonitorConfig


def _safe(v: Any) -> Any:
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, dict):
        return {str(k): _safe(val) for k, val in v.items()}
    if isinstance(v, list):
        return [_safe(x) for x in v]
    return str(v)


class AIDataRetrievalService:
    """Read-only retrieval layer for AI assistant. Never mutates CSVs/caches."""

    def __init__(self, config: Optional[MonitorConfig] = None):
        self.config = config or MonitorConfig.from_env()
        self.comparison_service = ComparisonService(config=self.config)

    def sources_snapshot(self) -> List[Dict[str, Any]]:
        out = []
        for st in store.status_list():
            out.append({
                "key": st.get("key"),
                "label": st.get("label"),
                "csv": st.get("path"),
                "available": st.get("available"),
                "row_count": st.get("row_count"),
                "last_modified": st.get("last_modified"),
                "error": st.get("error"),
            })
        # runtime monitoring/alerts sources
        manifest_paths = list(self.config.runs_dir.glob("*/manifest.json")) if self.config.runs_dir.exists() else []
        manifest_stats = []
        for path in manifest_paths:
            try:
                manifest_stats.append((path, path.stat().st_mtime))
            except OSError:
                continue
        latest_manifest = max(manifest_stats, key=lambda item: item[1], default=(None, None))[0]
        try:
            manifest_modified = datetime.fromtimestamp(latest_manifest.stat().st_mtime, tz=timezone.utc).isoformat() if latest_manifest else None
        except OSError:
            manifest_modified = None
        out.append({
            "key": "monitoring_runs",
            "label": "Monitoring Run Manifests",
            "csv": str(self.config.runs_dir),
            "available": self.config.runs_dir.exists(),
            "row_count": len(manifest_paths),
            "last_modified": manifest_modified,
            "error": None,
        })
        alert_snapshot = self.stored_alerts_summary(limit=1)
        alert_path = self.config.state_dir / "alerts.json"
        try:
            alert_modified = datetime.fromtimestamp(alert_path.stat().st_mtime, tz=timezone.utc).isoformat() if alert_path.is_file() else None
        except OSError:
            alert_modified = None
        out.append({
            "key": "alerts",
            "label": "Persisted Alert Store",
            "csv": str(alert_path),
            "available": alert_snapshot["available"],
            "row_count": alert_snapshot["total"],
            "last_modified": alert_modified,
            "error": alert_snapshot["error"],
        })
        return out

    def project_overview(self) -> Dict[str, Any]:
        ov = overview()
        ddf = store.df("drivers_enriched")
        if ddf.empty:
            ddf = store.df("drivers")
        missing_sha = 0
        if not ddf.empty and "SHA256" in ddf.columns:
            missing_sha = int(ddf["SHA256"].astype(str).map(is_missing_hash).sum())
        ov["computed"] = {
            "drivers_rows": int(len(ddf)),
            "missing_or_invalid_sha256": missing_sha,
        }
        ov["sources"] = self.sources_snapshot()
        return _safe(ov)

    def search_drivers(self, q: str = "", *, missing_sha: bool = False, limit: int = 10) -> Dict[str, Any]:
        if missing_sha:
            ddf = store.df("drivers_enriched")
            if ddf.empty:
                ddf = store.df("drivers")
            if ddf.empty:
                return {"items": [], "total": 0, "note": "Driver inventory unavailable."}
            rows_df = ddf[ddf["SHA256"].astype(str).map(is_missing_hash)] if "SHA256" in ddf.columns else ddf.head(0)
            rows = df_records(rows_df.head(limit))
            return {"items": _safe(rows), "total": int(len(rows_df)), "note": "Filtered by missing/invalid SHA256 from actual driver inventory."}
        return _safe(list_drivers(q=q, page_size=limit, page=1))

    def get_driver_bundle(self, identifier: str) -> Dict[str, Any]:
        return _safe(get_driver(identifier))

    def search_cves(self, q: str = "", severity: str = "", limit: int = 10) -> Dict[str, Any]:
        return _safe(list_cves(q=q, severity=severity, page_size=limit, page=1, sort_by="CVSSScore", sort_dir="desc"))

    def search_risk(self, q: str = "", category: str = "", limit: int = 10) -> Dict[str, Any]:
        return _safe(list_risk(q=q, category=category, page_size=limit, page=1, sort_by="RiskPriorityScore", sort_dir="desc"))

    def search_blocklist(self, q: str = "", status: str = "", limit: int = 10) -> Dict[str, Any]:
        return _safe(list_blocklist(q=q, status=status, page_size=limit, page=1))

    def search_evidence(self, q: str = "", confirmed: str = "", limit: int = 10) -> Dict[str, Any]:
        return _safe(list_evidence(q=q, confirmed=confirmed, page_size=limit, page=1))

    def monitoring_summary(self, limit: int = 5) -> Dict[str, Any]:
        runs = []
        manifest_errors = []
        if self.config.runs_dir.exists():
            manifests = list(self.config.runs_dir.glob("*/manifest.json"))
            loaded = []
            for p in manifests:
                try:
                    m = json.loads(p.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    manifest_errors.append({"run_id": p.parent.name, "file": p.name, "error": exc.__class__.__name__})
                    continue
                if not isinstance(m, dict):
                    manifest_errors.append({"run_id": p.parent.name, "file": p.name, "error": "InvalidJSONShape"})
                    continue
                try:
                    manifest_modified = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat()
                except OSError:
                    manifest_modified = None
                loaded.append({
                    "run_id": m.get("run_id"),
                    "status": m.get("status"),
                    "started_at": m.get("started_at"),
                    "ended_at": m.get("ended_at"),
                    "platform": m.get("platform"),
                    "summary": m.get("summary", {}),
                    "source_file": "manifest.json",
                    "source_last_modified": manifest_modified,
                })

            def sort_timestamp(run: Dict[str, Any]) -> float:
                for value in (run.get("ended_at"), run.get("started_at")):
                    if not value:
                        continue
                    try:
                        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                        if parsed.tzinfo is None:
                            parsed = parsed.replace(tzinfo=timezone.utc)
                        return parsed.timestamp()
                    except (TypeError, ValueError, OverflowError):
                        continue
                try:
                    return datetime.fromisoformat(str(run.get("source_last_modified")).replace("Z", "+00:00")).timestamp()
                except (TypeError, ValueError, OverflowError):
                    return 0.0

            loaded.sort(key=sort_timestamp, reverse=True)
            runs = loaded[:max(1, min(limit, 100))]
        latest_cmp = self.comparison_service.latest_comparison()
        return _safe({"runs": runs, "manifest_errors": manifest_errors, "latest_comparison": latest_cmp})

    def _stored_alert_items(self) -> tuple[List[Dict[str, Any]], Optional[str]]:
        path = self.config.state_dir / "alerts.json"
        if not path.exists():
            return [], None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return [], f"Could not read persisted alert store ({exc.__class__.__name__})."
        items = data.get("items", []) if isinstance(data, dict) else data
        if not isinstance(items, list):
            return [], "Persisted alert store has an invalid record shape."
        return [item for item in items if isinstance(item, dict)], None

    def stored_alerts_summary(self, limit: int = 10) -> Dict[str, Any]:
        items, error = self._stored_alert_items()
        statuses: Dict[str, int] = {}
        severities: Dict[str, int] = {}
        for item in items:
            status = str(item.get("status") or "unknown").lower()
            severity = str(item.get("severity") or "unknown").lower()
            statuses[status] = statuses.get(status, 0) + 1
            severities[severity] = severities.get(severity, 0) + 1
        return {
            "available": error is None and (self.config.state_dir / "alerts.json").is_file(),
            "error": error,
            "source_file": "alerts.json",
            "summary": {"total": len(items), "by_status": statuses, "by_severity": severities},
            "items": items[-max(1, min(limit, 100)):],
            "total": len(items),
        }

    def stored_alert_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        items, _ = self._stored_alert_items()
        return next((item for item in items if str(item.get("alert_id") or "") == alert_id), None)

    def monitoring_run_driver_counts(self, run_id: str) -> Dict[str, Any]:
        """Compute basic driver counts from an isolated run's actual output CSVs (read-only)."""
        if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
            return {}
        run_dir = self.config.runs_dir / run_id
        out_dir = run_dir / "output"
        result: Dict[str, Any] = {"run_id": run_id}
        candidates = [out_dir / "drivers_enriched.csv", out_dir / "drivers.csv"]
        for p in candidates:
            if not p.exists():
                continue
            try:
                with p.open("r", encoding="utf-8-sig", newline="") as f:
                    rows = list(csv.DictReader(f))
            except (OSError, UnicodeDecodeError, csv.Error):
                result["drivers_count_error"] = f"Failed to read {p.name}"
                return result
            result["drivers_source_file"] = p.name
            result["drivers_discovered"] = len(rows)
            missing_sha = 0
            running = 0
            stopped = 0
            for row in rows:
                sha = str(row.get("SHA256", "") or "").strip().lower()
                if not sha or sha in {"missing_or_invalid_sha256", "n/a", "na", "none", "null", "unknown"} or len(sha) != 64:
                    missing_sha += 1
                state = str(row.get("State", "") or "").strip().lower()
                if state == "running":
                    running += 1
                elif state == "stopped":
                    stopped += 1
            result["drivers_missing_or_invalid_sha256"] = missing_sha
            result["drivers_running"] = running
            result["drivers_stopped"] = stopped
            return result
        result["drivers_count_note"] = "No driver CSV output found for run."
        return result

    def alerts_summary(self, driver: str = "", cve: str = "", severity: str = "", status: str = "", limit: int = 10) -> Dict[str, Any]:
        summary = alert_service.summary()
        listing = alert_service.list_alerts(severity=severity or None, status=status or None, driver=driver or None, cve=cve or None, page=1, page_size=limit)
        return _safe({"summary": summary, "items": listing.get("items", []), "total": listing.get("total", 0)})

    def compare_drivers(self, left: str, right: str) -> Dict[str, Any]:
        return {
            "left": self.get_driver_bundle(left),
            "right": self.get_driver_bundle(right),
            "note": "Comparison uses existing CSV evidence records only; missing data remains unknown."
        }


ai_data_retrieval = AIDataRetrievalService()
