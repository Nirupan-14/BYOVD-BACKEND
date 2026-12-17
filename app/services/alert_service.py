from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.services.comparison_service import ComparisonService, RISK_LEVEL_ORDER, risk_level_for_row
from app.services.notification_service import notification_service
from monitoring.config import MonitorConfig
from monitoring.stage_runner import BLOCKLIST_CSV, DRIVER_LEVEL_CSV, DRIVERS_ENRICHED_CSV, RISK_ASSESSMENT_CSV


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
HIGH_RISK_LEVELS = {"high", "critical"}
# Domains whose complete target/base output is required before generating
# evidence-based alerts. Auxiliary research views (raw NVD, validated CVE,
# applicability) may be absent without invalidating these primary domains.
ALERT_REQUIRED_DOMAINS = ("drivers", "blocklist", "cves", "risk")
# A CVE alert may only be described as driver-level evidence when the
# verification pipeline actually produced a same-driver-component verdict.
DRIVER_LEVEL_VERDICTS = {
    "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW",
    "SAME_COMPONENT_POTENTIAL_RELEVANCE_REQUIRES_REVIEW",
}
RESEARCH_LEAD_VERDICTS = {
    "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED",
    "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW",
    "DIFFERENT_COMPONENT_CVE_EVIDENCE",
    "NVD_EVIDENCE_UNAVAILABLE",
}
# Stages that must have completed successfully before driver-level CVE output
# can be treated as verified. Legacy runs without this provenance are shown as
# research leads only; their CVE rows are never promoted to driver-level alerts.
CVE_COVERAGE_STAGES = ("cve_evidence_verification", "driver_level_verification")
IMPORTANT_DRIVER_FIELDS = {
    "Name", "PathName", "ResolvedPath", "Path", "CompanyName", "Company",
    "FileVersion", "ProductVersion", "Version", "ProductName", "SHA256",
    "SignatureStatus", "IsSigned", "SignerSubject", "Signer", "Thumbprint",
    "ServiceType", "StartMode", "State", "Started", "Status", "PathExists",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm(v: Any) -> str:
    return str(v or "").strip()


def _norm_hash(v: Any) -> str:
    s = _norm(v).lower()
    if len(s) == 64 and all(c in "0123456789abcdef" for c in s):
        return s
    return ""


def _parse_ts(v: Any) -> Optional[datetime]:
    s = _norm(v)
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _safe_read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _safe_read_csv(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        return []
    try:
        import csv
        with path.open("r", encoding="utf-8-sig", newline="") as f:
            return [{str(k or ""): ("" if v is None else str(v)) for k, v in row.items()} for row in csv.DictReader(f)]
    except Exception:
        return []


class AlertService:
    def __init__(self, config: Optional[MonitorConfig] = None, comparison_service: Optional[ComparisonService] = None):
        self.config = config or MonitorConfig.from_env()
        self.comparison_service = comparison_service or ComparisonService(config=self.config)
        self._lock = threading.RLock()
        self.state_dir = self.config.state_dir
        self.alerts_file = self.state_dir / "alerts.json"
        self.state_file = self.state_dir / "alerts_state.json"
        self.state_dir.mkdir(parents=True, exist_ok=True)

    # ---------------- persistence ----------------
    def _load_state(self) -> Dict[str, Any]:
        state = _safe_read_json(self.state_file, {})
        if not isinstance(state, dict):
            state = {}
        state.setdefault("last_processed_target_run_id", None)
        state.setdefault("updated_at", None)
        return state

    def _save_state(self, state: Dict[str, Any]) -> None:
        state["updated_at"] = _utc_now()
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(self.state_file)

    def _load_alerts(self) -> List[Dict[str, Any]]:
        data = _safe_read_json(self.alerts_file, [])
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            data = data["items"]
        if not isinstance(data, list):
            return []
        out = []
        for item in data:
            if isinstance(item, dict) and _norm(item.get("alert_id")):
                out.append(item)
        return out

    def _alerts_source_status(self) -> Dict[str, Any]:
        if not self.alerts_file.exists():
            return {
                "available": True,
                "source_file": self.alerts_file.name,
                "source_exists": False,
                "last_modified": None,
                "error": None,
            }
        try:
            data = json.loads(self.alerts_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data = data.get("items")
            if not isinstance(data, list):
                return {
                    "available": False,
                    "source_file": self.alerts_file.name,
                    "source_exists": True,
                    "last_modified": None,
                    "error": "Alert store has an invalid JSON structure.",
                }
            modified_at = datetime.fromtimestamp(
                self.alerts_file.stat().st_mtime,
                tz=timezone.utc,
            ).isoformat()
        except (OSError, UnicodeError, json.JSONDecodeError):
            return {
                "available": False,
                "source_file": self.alerts_file.name,
                "source_exists": True,
                "last_modified": None,
                "error": "Alert store could not be read or parsed.",
            }
        return {
            "available": True,
            "source_file": self.alerts_file.name,
            "source_exists": True,
            "last_modified": modified_at,
            "error": None,
        }

    def _save_alerts(self, alerts: List[Dict[str, Any]]) -> None:
        payload = {"updated_at": _utc_now(), "items": alerts}
        tmp = self.alerts_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.alerts_file)

    # ---------------- helpers ----------------
    def _alert_id(self, fingerprint: str) -> str:
        return "ALRT-" + hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:16].upper()

    def _is_valid_cve(self, cve_id: str) -> bool:
        c = _norm(cve_id).upper()
        if not c:
            return False
        # basic CVE ID shape; avoids fabricated junk
        import re
        return bool(re.fullmatch(r"CVE-\d{4}-\d{4,}", c))

    def _source_file_for_domain(self, domain: str, comparison: Dict[str, Any]) -> Optional[str]:
        dom = ((comparison.get("domains") or {}).get(domain) or {})
        return _norm(dom.get("target_file")) or _norm(dom.get("base_file")) or None

    def _device_id_for_run(self, run_id: str) -> str:
        """Best-effort device identifier for a monitoring/inventory run."""
        if not run_id:
            return ""
        try:
            data = json.loads((self.config.runs_dir / run_id / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return ""
        if not isinstance(data, dict):
            return ""
        device = data.get("device")
        if isinstance(device, dict):
            return _norm(device.get("device_id"))
        return _norm(data.get("device_id"))

    def _has_cve_row_coverage(self, run_id: str) -> bool:
        """Return True when a run proves reconciled driver-level CVE coverage.

        The monitoring manifest records every pipeline stage. Legacy or manually
        assembled runs may have a driver_level_results.csv without the
        verification stages that produce reconciled row-level coverage. Those
        rows are research leads only, never verified driver-level alerts.
        """
        if not run_id:
            return False
        try:
            data = json.loads((self.config.runs_dir / run_id / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return False
        if not isinstance(data, dict):
            return False
        stages = data.get("stages")
        if not isinstance(stages, list):
            return False
        statuses: Dict[str, str] = {}
        for stage in stages:
            if not isinstance(stage, dict):
                continue
            name = _norm(stage.get("name")).lower()
            status = _norm(stage.get("status") or stage.get("result")).lower()
            if name:
                statuses[name] = status
        return all(statuses.get(name) in {"success", "completed", "ok"} for name in CVE_COVERAGE_STAGES)

    def _cve_item_is_driver_level(self, item: Dict[str, Any]) -> bool:
        details = item.get("details") or {}
        verdict = _norm(details.get("verdict") or item.get("DriverLevelAssessment") or item.get("verdict")).upper()
        # A same-component verdict is required. ConfirmedVulnerable is a
        # separate attribute and is never inferred from vendor/product matches.
        return verdict in DRIVER_LEVEL_VERDICTS

    def _cve_item_is_research_lead(self, item: Dict[str, Any]) -> bool:
        if self._cve_item_is_driver_level(item):
            return False
        details = item.get("details") or {}
        verdict = _norm(details.get("verdict") or item.get("DriverLevelAssessment") or item.get("verdict")).upper()
        return verdict in RESEARCH_LEAD_VERDICTS or not verdict

    def _make_alert(self, *, category: str, severity: str, title: str, explanation: str, driver_name: str = "", sha256: str = "", cve_id: str = "", source_file: str = "", source_run_id: str = "", base_run_id: str = "", target_run_id: str = "", evidence: Optional[List[Dict[str, Any]]] = None, fingerprint: str = "") -> Dict[str, Any]:
        now = _utc_now()
        fp = fingerprint or "|".join([category, driver_name.lower(), sha256.lower(), cve_id.upper(), source_file.lower()])
        alert_id = self._alert_id(fp)
        return {
            "alert_id": alert_id,
            "fingerprint": fp,
            "category": category,
            "severity": severity,
            "status": "open",        # open|acknowledged|resolved
            "state": "new",          # new|repeated|reopened|resolved
            "title": title,
            "explanation": explanation,
            "driver_name": driver_name or None,
            "sha256": sha256 or None,
            "cve_id": cve_id.upper() or None,
            "evidence": evidence or [],
            "source_file": source_file or None,
            "source_run_id": source_run_id or None,
            "base_run_id": base_run_id or None,
            "target_run_id": target_run_id or None,
            "inventory_scan_id": target_run_id or source_run_id or None,
            "device_id": self._device_id_for_run(target_run_id or source_run_id) or None,
            "detected_at": now,
            "last_detected_at": now,
            "occurrence_count": 1,
            "review_status": "open",
            "acknowledged_at": None,
            "resolved_at": None,
            "history": [{"at": now, "event": "detected", "message": "Alert detected from monitoring comparison."}],
        }

    def _append_history(self, alert: Dict[str, Any], event: str, message: str) -> None:
        alert.setdefault("history", []).append({"at": _utc_now(), "event": event, "message": message})

    def _upsert_alerts(self, existing: List[Dict[str, Any]], generated: List[Dict[str, Any]], target_run_id: str) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
        by_fp = {(_norm(a.get("fingerprint")) or _norm(a.get("alert_id"))): a for a in existing}
        stats = {"created": 0, "repeated": 0, "reopened": 0, "resolved": 0, "unchanged": 0}
        seen_fp: set[str] = set()
        now = _utc_now()

        for g in generated:
            fp = _norm(g.get("fingerprint"))
            if not fp:
                continue
            seen_fp.add(fp)
            cur = by_fp.get(fp)
            if cur is None:
                existing.append(g)
                by_fp[fp] = g
                stats["created"] += 1
                notification_service.notify(g, "created")
                continue
            # seen again
            cur["last_detected_at"] = now
            cur["occurrence_count"] = int(cur.get("occurrence_count") or 1) + 1
            cur["source_run_id"] = g.get("source_run_id") or cur.get("source_run_id")
            cur["target_run_id"] = g.get("target_run_id") or cur.get("target_run_id")
            cur["base_run_id"] = g.get("base_run_id") or cur.get("base_run_id")
            cur["evidence"] = g.get("evidence") or cur.get("evidence") or []
            cur["severity"] = g.get("severity") or cur.get("severity")
            cur["explanation"] = g.get("explanation") or cur.get("explanation")
            prev_status = _norm(cur.get("status")).lower()
            if prev_status == "resolved":
                cur["status"] = "open"
                cur["review_status"] = "open"
                cur["state"] = "reopened"
                cur["resolved_at"] = None
                self._append_history(cur, "reopened", f"Condition detected again in run {target_run_id}.")
                stats["reopened"] += 1
                notification_service.notify(cur, "reopened")
            elif prev_status == "acknowledged":
                cur["state"] = "repeated"
                self._append_history(cur, "repeated", f"Condition detected again in run {target_run_id} (still acknowledged).")
                stats["repeated"] += 1
            else:
                cur["status"] = "open"
                cur["review_status"] = "open"
                cur["state"] = "repeated"
                self._append_history(cur, "repeated", f"Condition detected again in run {target_run_id}.")
                stats["repeated"] += 1

        # Auto-resolve previously open/acknowledged alerts that were not seen in this complete comparison.
        # Only for alerts that came from the same comparison stream (have fingerprints/categories we manage).
        for cur in existing:
            fp = _norm(cur.get("fingerprint"))
            if not fp or fp in seen_fp:
                continue
            if _norm(cur.get("status")).lower() in {"open", "acknowledged"} and _norm(cur.get("target_run_id")) and _norm(cur.get("target_run_id")) != target_run_id:
                # Resolve only if this alert belongs to comparison-driven categories.
                if _norm(cur.get("category")) in {
                    "new_vulnerable_driver_candidate", "new_cve_association", "new_cve_research_lead",
                    "new_blocklist_match", "risk_level_increased", "new_high_critical_risk",
                    "important_driver_metadata_change", "missing_driver_identity",
                }:
                    cur["status"] = "resolved"
                    cur["review_status"] = "resolved"
                    cur["state"] = "resolved"
                    cur["resolved_at"] = now
                    self._append_history(cur, "resolved", f"Condition not detected in latest comparable run {target_run_id}.")
                    stats["resolved"] += 1
        if not generated:
            stats["unchanged"] = 0
        return existing, stats

    # ---------------- generation ----------------
    def _load_target_rows(self, run_id: str) -> Dict[str, List[Dict[str, str]]]:
        out = self.config.runs_dir / run_id / "output"
        return {
            "drivers": _safe_read_csv(out / DRIVERS_ENRICHED_CSV),
            "risk": _safe_read_csv(out / RISK_ASSESSMENT_CSV),
        }

    def _index_by_identity(self, rows: List[Dict[str, str]], name_keys: List[str]) -> Dict[str, Dict[str, str]]:
        idx: Dict[str, Dict[str, str]] = {}
        for row in rows:
            sha = _norm_hash(row.get("SHA256")) or _norm_hash(row.get("DriverSHA256"))
            name = ""
            for k in name_keys:
                name = _norm(row.get(k))
                if name:
                    break
            key = f"sha256:{sha}" if sha else (f"name:{name.lower()}" if name else "")
            if key and key not in idx:
                idx[key] = row
        return idx

    def _driver_identity(self, item: Dict[str, Any]) -> Tuple[str, str]:
        row = item.get("row") or {}
        sha = (
            _norm_hash(item.get("sha256"))
            or _norm_hash(row.get("SHA256"))
            or _norm_hash(row.get("DriverSHA256"))
        )
        name = _norm(
            item.get("driver_name") or item.get("Name") or item.get("DriverName")
            or row.get("Name") or row.get("DriverName") or row.get("ServiceName")
        )
        return name, sha

    def _is_complete_comparison(self, comparison: Dict[str, Any]) -> bool:
        """Return True only when the domains used to generate alerts are complete.

        The comparison endpoint also reports auxiliary NVD/applicability views.
        Those views are useful for research but are not required to evaluate
        blocklist/risk/driver/CVE evidence alerts. Treating a missing auxiliary
        view as "comparison incomplete" would suppress valid alerts for the
        domains that *are* fully available.
        """
        if not comparison.get("found") or not comparison.get("comparable"):
            return False
        for run_key in ("base_run", "target_run"):
            run = comparison.get(run_key) or {}
            status = _norm(run.get("effective_status") or run.get("status")).lower()
            if status not in {"success", "completed"}:
                return False
        domains = comparison.get("domains")
        if not isinstance(domains, dict):
            return False
        for name in ALERT_REQUIRED_DOMAINS:
            domain = domains.get(name)
            if (
                not isinstance(domain, dict)
                or domain.get("incomplete")
                or domain.get("base_available") is not True
                or domain.get("target_available") is not True
            ):
                return False
        return True

    def _alerts_from_comparison(self, comparison: Dict[str, Any]) -> List[Dict[str, Any]]:
        if not self._is_complete_comparison(comparison):
            return []
        base_run_id = _norm(((comparison.get("base_run") or {}).get("run_id")))
        target_run_id = _norm(((comparison.get("target_run") or {}).get("run_id")))
        if not target_run_id:
            return []
        domains = comparison.get("domains") or {}
        rows = self._load_target_rows(target_run_id)
        risk_idx = self._index_by_identity(rows["risk"], ["DriverName", "Name", "ServiceName"])
        alerts: List[Dict[str, Any]] = []

        # CVE evidence. Driver-level alerts are only created when the run
        # manifests prove the verification stages completed (reconciled row
        # coverage). Otherwise the association is surfaced as a research lead
        # and never described as a driver vulnerability.
        cve_dom = domains.get("cves") or {}
        cve_coverage_ok = self._has_cve_row_coverage(base_run_id) and self._has_cve_row_coverage(target_run_id)
        if not cve_dom.get("incomplete"):
            verified_by_drv: Dict[str, Dict[str, Any]] = {}
            lead_by_drv: Dict[str, Dict[str, Any]] = {}
            for item in cve_dom.get("added") or []:
                ident = _norm(item.get("identity_key"))
                if not ident:
                    continue
                cve_id = _norm(item.get("cve_id")).upper()
                if not self._is_valid_cve(cve_id):
                    continue
                bucket = verified_by_drv if (cve_coverage_ok and self._cve_item_is_driver_level(item)) else lead_by_drv
                g = bucket.setdefault(ident, {"driver_name": _norm(item.get("driver_name")), "sha256": _norm_hash(item.get("sha256")), "cves": []})
                g["cves"].append(item)

            for ident, g in verified_by_drv.items():
                drv_name, sha = g["driver_name"], g["sha256"]
                cves = [str((x.get("cve_id") or "")).upper() for x in g["cves"] if _norm(x.get("cve_id"))]
                if not cves:
                    continue
                # Use target risk context when available for severity
                risk_row = risk_idx.get(ident, {})
                risk_level = risk_level_for_row(risk_row)
                severity = "critical" if risk_level == "critical" else "high" if risk_level == "high" else "medium"
                alerts.append(self._make_alert(
                    category="new_vulnerable_driver_candidate",
                    severity=severity,
                    title=f"New driver-level CVE evidence: {drv_name or ident}",
                    explanation=(
                        f"New driver-level CVE evidence appeared for this driver in the latest comparable scan "
                        f"({', '.join(sorted(set(cves))[:5])}). The verifier recorded a same-component signal; "
                        "this still requires analyst review and is not proof of exploitation."
                    ),
                    driver_name=drv_name,
                    sha256=sha,
                    source_file=self._source_file_for_domain("cves", comparison) or DRIVER_LEVEL_CSV,
                    source_run_id=target_run_id,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    evidence=[{"type": "cve_additions", "identity_key": ident, "cves": sorted(set(cves))[:20], "sample": g["cves"][:5]}],
                    fingerprint=f"new_vulnerable_driver_candidate|{ident}|{','.join(sorted(set(cves)))}",
                ))

            # Product/vendor or unverified associations remain research leads.
            for ident, g in lead_by_drv.items():
                drv_name, sha = g["driver_name"], g["sha256"]
                cves = [str((x.get("cve_id") or "")).upper() for x in g["cves"] if _norm(x.get("cve_id"))]
                if not cves:
                    continue
                worst = max(
                    (_norm(((x.get("details") or {}).get("severity"))).lower() for x in g["cves"]),
                    key=lambda s: SEVERITY_ORDER.get(s, 0),
                    default="low",
                )
                severity = "medium" if worst in {"critical", "high", "medium"} else "low"
                alerts.append(self._make_alert(
                    category="new_cve_research_lead",
                    severity=severity,
                    title=f"New CVE research lead: {drv_name or ident}",
                    explanation=(
                        f"New CVE association(s) appeared ({', '.join(sorted(set(cves))[:5])}) but the verifier did "
                        "not establish same-driver-component coverage. This is a product/vendor-level research lead, "
                        "not a confirmed driver vulnerability."
                    ),
                    driver_name=drv_name,
                    sha256=sha,
                    source_file=self._source_file_for_domain("cves", comparison) or DRIVER_LEVEL_CSV,
                    source_run_id=target_run_id,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    evidence=[{"type": "cve_research_lead", "identity_key": ident, "cves": sorted(set(cves))[:20], "coverage_verified": cve_coverage_ok}],
                    fingerprint=f"new_cve_research_lead|{ident}|{','.join(sorted(set(cves)))}",
                ))

            # Newly identified driver-level CVE associations (per CVE)
            for item in cve_dom.get("added") or []:
                if not (cve_coverage_ok and self._cve_item_is_driver_level(item)):
                    continue
                cve_id = _norm(item.get("cve_id")).upper()
                if not self._is_valid_cve(cve_id):
                    continue
                ident = _norm(item.get("identity_key"))
                drv_name, sha = self._driver_identity(item)
                sev = _norm(((item.get("details") or {}).get("severity"))).lower()
                severity = "high" if sev in {"critical", "high"} else "medium" if sev == "medium" else "low"
                alerts.append(self._make_alert(
                    category="new_cve_association",
                    severity=severity,
                    title=f"New driver-level CVE association: {drv_name or ident} -> {cve_id}",
                    explanation="A new driver-level CVE association was detected by comparing verified scan outputs. This indicates new evidence requiring review, not automatic exploit confirmation.",
                    driver_name=drv_name,
                    sha256=sha,
                    cve_id=cve_id,
                    source_file=self._source_file_for_domain("cves", comparison) or DRIVER_LEVEL_CSV,
                    source_run_id=target_run_id,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    evidence=[{"type": "cve_added", "item": item}],
                    fingerprint=f"new_cve_association|{ident}|{cve_id}",
                ))

        # New Microsoft vulnerable driver blocklist matches
        bl_dom = domains.get("blocklist") or {}
        if not bl_dom.get("incomplete"):
            for bucket, items in (("added", bl_dom.get("added") or []), ("modified", bl_dom.get("modified") or [])):
                for item in items:
                    row = item.get("row") or {}
                    changes = item.get("changes") or {}
                    status_change = changes.get("AnalysisStatus") or changes.get("BlocklistStatus") or {}
                    status = _norm(
                        row.get("AnalysisStatus") or row.get("BlocklistStatus")
                        or item.get("AnalysisStatus") or item.get("BlocklistStatus")
                        or status_change.get("to")
                    )
                    previous_status = _norm(status_change.get("from"))
                    positive_statuses = {"POTENTIAL_DENY_MATCH", "BLOCKED", "PRESENT", "MATCH", "MATCHED"}
                    if status.upper() not in positive_statuses:
                        continue
                    if bucket == "modified" and previous_status.upper() in positive_statuses:
                        changed_rule = any(
                            key in changes and _norm(changes[key].get("from")) != _norm(changes[key].get("to"))
                            for key in ("MatchedRuleID", "MatchedFriendlyName")
                        )
                        if previous_status.upper() == status.upper() and not changed_rule:
                            continue
                    drv_name, sha = self._driver_identity(item)
                    ident = _norm(item.get("identity_key"))
                    rule_id = _norm(row.get("MatchedRuleID") or (changes.get("MatchedRuleID") or {}).get("to"))
                    alerts.append(self._make_alert(
                        category="new_blocklist_match",
                        severity="critical",
                        title=f"New blocklist match: {drv_name or ident}",
                        explanation="The latest comparable scan reports a Microsoft blocklist deny-match signal. Review the policy evidence before taking action.",
                        driver_name=drv_name,
                        sha256=sha,
                        source_file=self._source_file_for_domain("blocklist", comparison) or BLOCKLIST_CSV,
                        source_run_id=target_run_id,
                        base_run_id=base_run_id,
                        target_run_id=target_run_id,
                        evidence=[{"type": "blocklist_change", "item": item}],
                        fingerprint=f"new_blocklist_match|{ident}|{status.upper()}|{rule_id}",
                    ))

        # Risk level increases and newly detected high/critical
        risk_dom = domains.get("risk") or {}
        if not risk_dom.get("incomplete"):
            for item in risk_dom.get("modified") or []:
                changes = item.get("changes") or {}
                risk_change = changes.get("RiskLevel") or {}
                before = _norm(risk_change.get("from")).lower()
                after = _norm(risk_change.get("to")).lower()
                if before not in RISK_LEVEL_ORDER or after not in RISK_LEVEL_ORDER or before == after:
                    continue
                if RISK_LEVEL_ORDER.get(after, 0) <= RISK_LEVEL_ORDER.get(before, 0):
                    continue
                drv_name, sha = self._driver_identity(item)
                ident = _norm(item.get("identity_key"))
                severity = "critical" if after == "critical" else "high" if after == "high" else "medium"
                alerts.append(self._make_alert(
                    category="risk_level_increased",
                    severity=severity,
                    title=f"Risk increased: {drv_name or ident} ({before or 'unknown'} -> {after})",
                    explanation="Risk assessment output changed to a higher level between two comparable scans. Review the underlying evidence; this is not automatic proof of exploitation.",
                    driver_name=drv_name,
                    sha256=sha,
                    source_file=self._source_file_for_domain("risk", comparison) or RISK_ASSESSMENT_CSV,
                    source_run_id=target_run_id,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    evidence=[{"type": "risk_change", "item": item}],
                    fingerprint=f"risk_level_increased|{ident}|{before}->{after}",
                ))
                if after in HIGH_RISK_LEVELS and before not in HIGH_RISK_LEVELS:
                    alerts.append(self._make_alert(
                        category="new_high_critical_risk",
                        severity="critical" if after == "critical" else "high",
                        title=f"New {after} risk finding: {drv_name or ident}",
                        explanation=f"Driver risk level became {after} in the latest comparable scan (previously {before}).",
                        driver_name=drv_name,
                        sha256=sha,
                        source_file=self._source_file_for_domain("risk", comparison) or RISK_ASSESSMENT_CSV,
                        source_run_id=target_run_id,
                        base_run_id=base_run_id,
                        target_run_id=target_run_id,
                        evidence=[{"type": "risk_change", "item": item}],
                        fingerprint=f"new_high_critical_risk|{ident}|{after}",
                    ))

            # Newly detected high/critical where driver appears as added in risk output
            for item in risk_dom.get("added") or []:
                row = item.get("row") or {}
                after = risk_level_for_row(row)
                if after not in HIGH_RISK_LEVELS:
                    continue
                drv_name, sha = self._driver_identity(item)
                ident = _norm(item.get("identity_key"))
                alerts.append(self._make_alert(
                    category="new_high_critical_risk",
                    severity="critical" if after == "critical" else "high",
                    title=f"New {after} risk finding: {drv_name or ident}",
                    explanation=f"Driver appears with {after} risk in the latest comparable scan risk output.",
                    driver_name=drv_name,
                    sha256=sha,
                    source_file=self._source_file_for_domain("risk", comparison) or RISK_ASSESSMENT_CSV,
                    source_run_id=target_run_id,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    evidence=[{"type": "risk_added", "item": item}],
                    fingerprint=f"new_high_critical_risk|{ident}|{after}|added",
                ))

        # Important driver metadata changes affecting vulnerability assessment
        drv_dom = domains.get("drivers") or {}
        if not drv_dom.get("incomplete"):
            for item in drv_dom.get("modified") or []:
                changes = item.get("changes") or {}
                important = {k: v for k, v in changes.items() if k in IMPORTANT_DRIVER_FIELDS}
                if not important:
                    continue
                drv_name, sha = self._driver_identity(item)
                ident = _norm(item.get("identity_key"))
                severity = "high" if any(k in important for k in ["SHA256", "Signer", "IsSigned", "Path"]) else "medium"
                alerts.append(self._make_alert(
                    category="important_driver_metadata_change",
                    severity=severity,
                    title=f"Important driver metadata changed: {drv_name or ident}",
                    explanation="Driver metadata changed in fields that can affect vulnerability assessment or identity confidence (e.g., hash/signature/path/version).",
                    driver_name=drv_name,
                    sha256=sha,
                    source_file=self._source_file_for_domain("drivers", comparison) or DRIVERS_ENRICHED_CSV,
                    source_run_id=target_run_id,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    evidence=[{"type": "metadata_change", "identity_key": ident, "changed_fields": important}],
                    fingerprint=f"important_driver_metadata_change|{ident}|{','.join(sorted(important.keys()))}",
                ))

        # Missing or invalid SHA256 is an evidence-quality issue: it limits
        # blocklist/CVE identity matching and must never be reported as "clean".
        drv_dom_for_hash = domains.get("drivers") or {}
        if not drv_dom_for_hash.get("incomplete"):
            seen_missing: set[str] = set()
            for row in rows["drivers"]:
                name = _norm(row.get("Name") or row.get("ServiceName") or row.get("DriverName") or row.get("Driver"))
                sha = _norm_hash(row.get("SHA256")) or _norm_hash(row.get("DriverSHA256"))
                if sha:
                    continue
                ident = f"name:{name.lower()}" if name else f"row:{abs(hash(tuple(sorted(row.items()))))}"
                if ident in seen_missing:
                    continue
                seen_missing.add(ident)
                alerts.append(self._make_alert(
                    category="missing_driver_identity",
                    severity="medium",
                    title=f"Missing or invalid SHA256: {name or ident}",
                    explanation=(
                        "The latest comparable scan contains a driver row without a valid SHA256 hash. "
                        "Blocklist and CVE identity matching may be incomplete for this driver; this is an "
                        "evidence-quality alert, not a vulnerability finding."
                    ),
                    driver_name=name,
                    sha256="",
                    source_file=self._source_file_for_domain("drivers", comparison) or DRIVERS_ENRICHED_CSV,
                    source_run_id=target_run_id,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    evidence=[{"type": "missing_sha256", "identity": ident, "row": row}],
                    fingerprint=f"missing_driver_identity|{ident}",
                ))

        # Deduplicate generated alerts by fingerprint in-memory
        uniq: Dict[str, Dict[str, Any]] = {}
        for a in alerts:
            uniq[_norm(a.get("fingerprint"))] = a
        for a in uniq.values():
            a.setdefault("inventory_scan_id", target_run_id)
            if not a.get("device_id"):
                a["device_id"] = self._device_id_for_run(target_run_id) or None
        return list(uniq.values())

    # ---------------- public API ----------------
    def refresh_from_latest_comparison(self, force: bool = False, expected_target_run_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            latest = self.comparison_service.latest_comparison()
            if not latest.get("found"):
                return {"ok": False, "generated": 0, "message": latest.get("message") or "No comparison available.", "comparison": latest}
            if not self._is_complete_comparison(latest):
                return {"ok": False, "generated": 0, "message": "Latest comparison is incomplete/not comparable; no alerts generated.", "comparison_status": latest.get("status"), "incomplete_reasons": latest.get("incomplete_reasons", [])}

            target_run_id = _norm(((latest.get("target_run") or {}).get("run_id")))
            expected = _norm(expected_target_run_id)
            if expected and target_run_id != expected:
                # The latest successful comparison does not include the scan that
                # just finished (e.g. it was failed/partial or a newer run raced
                # in). Never attach stale evidence to a different inventory scan.
                return {
                    "ok": False,
                    "generated": 0,
                    "message": "Latest comparison target does not match the expected inventory scan; alerts were not updated.",
                    "target_run_id": target_run_id or None,
                    "expected_target_run_id": expected,
                }
            state = self._load_state()
            if not force and target_run_id and state.get("last_processed_target_run_id") == target_run_id:
                return {"ok": True, "generated": 0, "message": "Alerts already up to date for latest comparison.", "target_run_id": target_run_id}

            generated = self._alerts_from_comparison(latest)
            alerts = self._load_alerts()
            alerts, stats = self._upsert_alerts(alerts, generated, target_run_id=target_run_id)
            # sort newest first
            alerts.sort(key=lambda a: (_norm(a.get("last_detected_at")), _norm(a.get("detected_at"))), reverse=True)
            self._save_alerts(alerts)
            state["last_processed_target_run_id"] = target_run_id
            state["last_comparison_status"] = latest.get("status")
            state["last_stats"] = stats
            self._save_state(state)
            return {"ok": True, "generated": len(generated), "target_run_id": target_run_id, "stats": stats}

    def list_alerts(self, *, severity: Optional[str] = None, category: Optional[str] = None, status: Optional[str] = None, driver: Optional[str] = None, q: Optional[str] = None, cve: Optional[str] = None, date_from: Optional[str] = None, date_to: Optional[str] = None, page: int = 1, page_size: int = 25) -> Dict[str, Any]:
        with self._lock:
            # Opportunistic refresh (safe/no-op when same target run)
            self.refresh_from_latest_comparison(force=False)
            alerts = self._load_alerts()

        def match(a: Dict[str, Any]) -> bool:
            if severity and _norm(a.get("severity")).lower() != severity.lower():
                return False
            if category and _norm(a.get("category")).lower() != category.lower():
                return False
            if status and _norm(a.get("status")).lower() != status.lower():
                return False
            if driver:
                d = driver.lower().strip()
                hay = " ".join([_norm(a.get("driver_name")), _norm(a.get("sha256")), _norm(a.get("title"))]).lower()
                if d not in hay:
                    return False
            if q:
                needle = q.lower().strip()
                hay = " ".join([
                    _norm(a.get("category")), _norm(a.get("title")), _norm(a.get("driver_name")),
                    _norm(a.get("sha256")), _norm(a.get("cve_id")), _norm(a.get("device_id")),
                    _norm(a.get("explanation")),
                ]).lower()
                if needle not in hay:
                    return False
            if cve and _norm(a.get("cve_id")).lower() != cve.lower().strip():
                return False
            dt = _parse_ts(a.get("last_detected_at") or a.get("detected_at"))
            if date_from:
                df = _parse_ts(date_from)
                if df and dt and dt < df:
                    return False
                if df and not dt:
                    return False
            if date_to:
                dto = _parse_ts(date_to)
                if dto and dt and dt > dto:
                    return False
                if dto and not dt:
                    return False
            return True

        filtered = [a for a in alerts if match(a)]
        total = len(filtered)
        page = max(1, page)
        page_size = max(1, min(page_size, 200))
        start = (page - 1) * page_size
        items = filtered[start:start + page_size]
        total_pages = max(1, (total + page_size - 1) // page_size)
        return {"items": items, "total": total, "page": page, "page_size": page_size, "total_pages": total_pages}

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            self.refresh_from_latest_comparison(force=False)
            for a in self._load_alerts():
                if _norm(a.get("alert_id")) == _norm(alert_id):
                    return a
        return None

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            source_status = self._alerts_source_status()
            if not source_status["available"]:
                return {
                    "total": 0,
                    "by_severity": {},
                    "by_status": {},
                    "by_category": {},
                    "critical_high_open": 0,
                    "open_critical": 0,
                    "open_high": 0,
                    "requiring_analyst_review": 0,
                    "unread": 0,
                    "recent": [],
                    **source_status,
                }
            self.refresh_from_latest_comparison(force=False)
            alerts = self._load_alerts()
            source_status = self._alerts_source_status()
        by_severity: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        by_category: Dict[str, int] = {}
        critical_high_open = 0
        open_critical = 0
        open_high = 0
        requiring_analyst_review = 0
        for a in alerts:
            sev = _norm(a.get("severity")).lower() or "unknown"
            st = _norm(a.get("status")).lower() or "unknown"
            cat = _norm(a.get("category")).lower() or "unknown"
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1
            by_category[cat] = by_category.get(cat, 0) + 1
            if st == "open" and sev in {"critical", "high"}:
                critical_high_open += 1
                if sev == "critical":
                    open_critical += 1
                else:
                    open_high += 1
            if _norm(a.get("review_status")).lower() == "open":
                requiring_analyst_review += 1
        alerts_sorted = sorted(alerts, key=lambda a: (_norm(a.get("last_detected_at")), _norm(a.get("detected_at"))), reverse=True)
        unread = sum(
            1 for a in alerts
            if _norm(a.get("status")).lower() == "open"
        )
        return {
            "total": len(alerts),
            "by_severity": by_severity,
            "by_status": by_status,
            "by_category": by_category,
            "critical_high_open": critical_high_open,
            "open_critical": open_critical,
            "open_high": open_high,
            "requiring_analyst_review": requiring_analyst_review,
            "unread": unread,
            "recent": alerts_sorted[:10],
            **source_status,
        }

    def history(self, limit: int = 100) -> Dict[str, Any]:
        with self._lock:
            self.refresh_from_latest_comparison(force=False)
            alerts = self._load_alerts()
        events = []
        for a in alerts:
            for h in a.get("history") or []:
                if isinstance(h, dict):
                    events.append({
                        "alert_id": a.get("alert_id"),
                        "category": a.get("category"),
                        "severity": a.get("severity"),
                        "driver_name": a.get("driver_name"),
                        "cve_id": a.get("cve_id"),
                        **h,
                    })
        events.sort(key=lambda e: _norm(e.get("at")), reverse=True)
        return {"found": True, "items": events[: max(1, min(limit, 500))], "total": len(events)}

    def record_scan_failure(self, *, run_id: str, error: str = "", platform: str = "") -> Optional[Dict[str, Any]]:
        """Create a deduplicated alert for a failed monitoring scan.

        Failed scans are operational alerts, not vulnerability findings. Each
        run gets its own alert (fingerprinted by run ID) so repeated failures
        stay visible without re-alerting for the same run.
        """
        run_id = _norm(run_id)
        if not run_id:
            return None
        fingerprint = f"monitoring_scan_failed|{run_id}"
        with self._lock:
            alerts = self._load_alerts()
            if any(_norm(a.get("fingerprint")) == fingerprint for a in alerts):
                return None
            alert = self._make_alert(
                category="monitoring_scan_failed",
                severity="medium",
                title=f"Monitoring scan failed: {run_id}",
                explanation=(
                    "A monitoring scan did not complete successfully. Prior successful results are preserved; "
                    "this alert indicates missing/stale evidence for this attempt and is not a vulnerability finding."
                ),
                source_run_id=run_id,
                target_run_id=run_id,
                evidence=[{"type": "scan_failure", "run_id": run_id, "error": _norm(error), "platform": _norm(platform)}],
                fingerprint=fingerprint,
            )
            alerts.append(alert)
            alerts.sort(key=lambda a: (_norm(a.get("last_detected_at")), _norm(a.get("detected_at"))), reverse=True)
            self._save_alerts(alerts)
            notification_service.notify(alert, "created")
            return alert

    def record_evidence_unavailable(self, *, run_id: str, reasons: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
        """Create a deduplicated operational alert for missing/stale evidence.

        An incomplete comparison means one or more required sources could not be
        read (for example a missing or stale blocklist/CVE/risk output). The
        correct interpretation is UNKNOWN, never "clean". This method records
        that operational state without inventing vulnerability findings.
        """
        run_id = _norm(run_id)
        if not run_id:
            return None
        cleaned = [r for r in (_norm(r) for r in (reasons or [])) if r]
        if not cleaned:
            return None
        signature = hashlib.sha256("|".join(sorted(cleaned)).encode("utf-8")).hexdigest()[:16]
        fingerprint = f"evidence_source_unavailable|{run_id}|{signature}"
        with self._lock:
            alerts = self._load_alerts()
            if any(_norm(a.get("fingerprint")) == fingerprint for a in alerts):
                return None
            alert = self._make_alert(
                category="evidence_source_unavailable",
                severity="medium",
                title=f"Evidence source unavailable/stale: {run_id}",
                explanation=(
                    "One or more required evidence sources could not be compared for this scan. "
                    "Findings for the affected domains are UNKNOWN, not clean. This is an operational "
                    "evidence-quality alert, not a vulnerability finding."
                ),
                source_run_id=run_id,
                target_run_id=run_id,
                evidence=[{"type": "evidence_unavailable", "run_id": run_id, "reasons": cleaned[:20]}],
                fingerprint=fingerprint,
            )
            alerts.append(alert)
            alerts.sort(key=lambda a: (_norm(a.get("last_detected_at")), _norm(a.get("detected_at"))), reverse=True)
            self._save_alerts(alerts)
            notification_service.notify(alert, "created")
            return alert

    def _set_status(self, alert_id: str, new_status: str, note: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            alerts = self._load_alerts()
            for a in alerts:
                if _norm(a.get("alert_id")) == _norm(alert_id):
                    now = _utc_now()
                    a["status"] = new_status
                    a["review_status"] = new_status
                    if new_status == "acknowledged":
                        a["acknowledged_at"] = now
                        a["state"] = "acknowledged"
                        self._append_history(a, "acknowledged", note or "Alert acknowledged by analyst.")
                    elif new_status == "resolved":
                        a["resolved_at"] = now
                        a["state"] = "resolved"
                        self._append_history(a, "resolved", note or "Alert marked resolved by analyst.")
                    elif new_status == "open":
                        a["resolved_at"] = None
                        a["state"] = "reopened"
                        self._append_history(a, "reopened", note or "Alert reopened.")
                    self._save_alerts(alerts)
                    notification_service.notify(a, new_status)
                    return a
        return None

    def acknowledge(self, alert_id: str, note: Optional[str] = None) -> Optional[Dict[str, Any]]:
        return self._set_status(alert_id, "acknowledged", note)

    def resolve(self, alert_id: str, note: Optional[str] = None) -> Optional[Dict[str, Any]]:
        return self._set_status(alert_id, "resolved", note)


alert_service = AlertService()
