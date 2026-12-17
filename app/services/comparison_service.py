from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from monitoring.config import MonitorConfig
from monitoring.stage_runner import (
    APPLICABILITY_CSV,
    BLOCKLIST_CSV,
    DRIVER_LEVEL_CSV,
    DRIVERS_ENRICHED_CSV,
    NVD_CSV,
    RISK_ASSESSMENT_CSV,
    VALIDATED_CVE_CSV,
)


INVALID_HASHES = {"", "MISSING_OR_INVALID_SHA256", "N/A", "NA", "NONE", "NULL", "UNKNOWN"}
HASH_FIELDS = ("SHA256", "DriverSHA256", "sha256")
NAME_FIELDS = ("Name", "ServiceName", "DriverName", "Driver")
DOMAIN_REQUIRED_STAGES = {
    "drivers": ("driver_discovery", "metadata_collection"),
    "blocklist": ("microsoft_blocklist",),
    "cves": (
        "nvd_analysis",
        "cve_validation",
        "applicability_analysis",
        "candidate_review",
        "cve_evidence_verification",
        "driver_level_verification",
    ),
    "nvd_evidence": ("nvd_analysis",),
    "validated_cves": ("nvd_analysis", "cve_validation"),
    "applicability": ("nvd_analysis", "cve_validation", "applicability_analysis"),
    "risk": ("risk_assessment",),
}
RISK_CATEGORY_LEVELS = {
    "CRITICAL_INVESTIGATION_PRIORITY": "critical",
    "HIGH_INVESTIGATION_PRIORITY": "high",
    "MEDIUM_INVESTIGATION_PRIORITY": "medium",
    "LOWER_PRIORITY_MANUAL_REVIEW": "low",
    "NO_DIRECT_RISK_SIGNAL_FOUND": "low",
    "INCOMPLETE_EVIDENCE": "incomplete",
}
RISK_LEVEL_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _norm(value: Any) -> str:
    return str(value or "").strip()


def _norm_hash(value: Any) -> str:
    v = _norm(value).lower()
    if v in {x.lower() for x in INVALID_HASHES}:
        return ""
    # accept only plausible sha256 hex
    if len(v) == 64 and all(c in "0123456789abcdef" for c in v):
        return v
    return ""


def _norm_name(value: Any) -> str:
    return _norm(value).lower()


def _first_value(row: Dict[str, str], fields: Tuple[str, ...]) -> str:
    for field in fields:
        value = _norm(row.get(field))
        if value:
            return value
    return ""


def _preferred_hash(row: Dict[str, str]) -> str:
    for field in HASH_FIELDS:
        value = _norm_hash(row.get(field))
        if value:
            return value
    return ""


def risk_level_for_row(row: Dict[str, str]) -> str:
    level = _norm(row.get("RiskLevel")).lower()
    if level in RISK_LEVEL_ORDER or level == "incomplete":
        return level
    category = _norm(row.get("RiskCategory")).upper()
    return RISK_CATEGORY_LEVELS.get(category, "")


def _safe_read_csv(path: Path) -> Tuple[List[Dict[str, str]], Optional[str], Optional[set[str]]]:
    if not path.exists():
        return [], f"missing file: {path.name}", None
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames or []
            columns = {str(field).strip() for field in fieldnames if field and str(field).strip()}
            if not columns:
                return [], f"CSV has no header: {path.name}", columns
            if len(columns) != len(fieldnames):
                return [], f"CSV has blank or duplicate headers: {path.name}", columns
            rows: List[Dict[str, str]] = []
            for row in reader:
                rows.append({str(k or "").strip(): ("" if v is None else str(v)) for k, v in row.items()})
            return rows, None, columns
    except Exception as e:  # noqa: BLE001
        return [], f"failed to read {path.name}: {e.__class__.__name__}", None


def _schema_error(domain: str, columns: Optional[set[str]]) -> Optional[str]:
    if not columns:
        return "CSV header is unavailable"
    has_identity = bool(set(HASH_FIELDS) & columns or set(NAME_FIELDS) & columns)
    if not has_identity:
        return "CSV is missing driver identity columns (SHA256/DriverSHA256 or driver name)"
    if domain == "drivers":
        required_groups = (
            ({"PathName", "ResolvedPath", "Path"}, "driver path"),
            ({"FileVersion", "ProductVersion", "Version"}, "driver version"),
            ({"CompanyName", "Company"}, "company"),
            ({"SignatureStatus", "IsSigned"}, "signature status"),
            ({"SignerSubject", "Signer"}, "signer"),
        )
        for aliases, label in required_groups:
            if not aliases & columns:
                return f"driver CSV is missing {label} columns"
    elif domain == "blocklist":
        required_groups = (
            ({"AnalysisStatus", "BlocklistStatus"}, "AnalysisStatus/BlocklistStatus"),
            ({"MatchedRuleID", "MatchedPolicyRule"}, "matched rule identifier"),
        )
        for aliases, label in required_groups:
            if not aliases & columns:
                return f"blocklist CSV is missing {label}"
    elif domain == "cves":
        required_groups = (
            ({"CVE_ID", "CVEID", "CVE", "cve_id"}, "CVE identifier"),
            ({"Severity", "NVD_Severity", "DriverLevelSeverity"}, "severity"),
            ({"CVSSScore", "NVD_CVSSScore", "DriverLevelScore"}, "CVSS score"),
            ({"DriverLevelAssessment", "DriverLevelVerdict", "EvidenceVerdict", "Verdict", "ApplicabilityVerdict"}, "driver-level assessment"),
        )
        for aliases, label in required_groups:
            if not aliases & columns:
                return f"CVE CSV is missing {label} columns"
    elif domain in {"nvd_evidence", "validated_cves", "applicability"}:
        if "CVE_ID" not in columns:
            return "CVE CSV is missing CVE_ID"
        if domain == "validated_cves" and "ValidationStatus" not in columns:
            return "validated CVE CSV is missing ValidationStatus"
        if domain == "applicability" and not {"ApplicabilityStatus", "ValidationStatus"} & columns:
            return "applicability CVE CSV is missing status columns"
    elif domain == "risk":
        required_groups = (
            ({"RiskCategory", "RiskLevel"}, "RiskCategory/RiskLevel"),
            ({"RiskPriorityScore", "RiskScore"}, "RiskPriorityScore/RiskScore"),
        )
        for aliases, label in required_groups:
            if not aliases & columns:
                return f"risk CSV is missing {label}"
    return None


def _canonical_driver_row(row: Dict[str, str]) -> Dict[str, str]:
    normalized = dict(row)
    normalized.update({
        "Name": _first_value(row, NAME_FIELDS),
        "SHA256": _preferred_hash(row),
        "DisplayName": _first_value(row, ("DisplayName",)),
        "PathName": _first_value(row, ("PathName", "ResolvedPath", "Path")),
        "ResolvedPath": _first_value(row, ("ResolvedPath", "PathName", "Path")),
        "FileVersion": _first_value(row, ("FileVersion", "Version")),
        "ProductVersion": _first_value(row, ("ProductVersion",)),
        "CompanyName": _first_value(row, ("CompanyName", "Company")),
        "ProductName": _first_value(row, ("ProductName",)),
        "OriginalFilename": _first_value(row, ("OriginalFilename",)),
        "SignatureStatus": _first_value(row, ("SignatureStatus", "IsSigned")),
        "SignerSubject": _first_value(row, ("SignerSubject", "Signer")),
    })
    return normalized


def _canonical_blocklist_row(row: Dict[str, str]) -> Dict[str, str]:
    normalized = dict(row)
    normalized.update({
        "Name": _first_value(row, NAME_FIELDS),
        "SHA256": _preferred_hash(row),
        "AnalysisStatus": _first_value(row, ("AnalysisStatus", "BlocklistStatus")),
        "MatchedRuleID": _first_value(row, ("MatchedRuleID", "MatchedPolicyRule")),
        "MatchedFriendlyName": _first_value(row, ("MatchedFriendlyName",)),
    })
    return normalized


def _canonical_cve_row(row: Dict[str, str]) -> Dict[str, str]:
    normalized = dict(row)
    normalized.update({
        "DriverName": _first_value(row, NAME_FIELDS),
        "DriverSHA256": _preferred_hash(row),
        "CVE_ID": _first_value(row, ("CVE_ID", "CVEID", "CVE", "cve_id")),
        "Severity": _first_value(row, ("NVD_Severity", "Severity", "DriverLevelSeverity")),
        "CVSSScore": _first_value(row, ("NVD_CVSSScore", "CVSSScore", "DriverLevelScore")),
        "DriverLevelAssessment": _first_value(
            row, ("DriverLevelAssessment", "DriverLevelVerdict", "EvidenceVerdict", "Verdict", "ApplicabilityVerdict")
        ),
        "AnalysisStatus": _first_value(row, ("AnalysisStatus",)),
        "ValidationStatus": _first_value(row, ("ValidationStatus",)),
        "ApplicabilityStatus": _first_value(row, ("ApplicabilityStatus",)),
        "CPECriteria": _first_value(row, ("CPECriteria",)),
        "ConfirmedVulnerable": _first_value(row, ("ConfirmedVulnerable",)),
        "HumanReviewRequired": _first_value(row, ("HumanReviewRequired",)),
        "Description": _first_value(row, ("Description",)),
    })
    return normalized


def _canonical_risk_row(row: Dict[str, str]) -> Dict[str, str]:
    normalized = dict(row)
    normalized.update({
        "Name": _first_value(row, NAME_FIELDS),
        "SHA256": _preferred_hash(row),
        "DriverSHA256": _preferred_hash(row),
        "RiskPriorityScore": _first_value(row, ("RiskPriorityScore", "RiskScore")),
        "RiskCategory": _first_value(row, ("RiskCategory", "RiskLevel")),
    })
    normalized["RiskLevel"] = risk_level_for_row(normalized)
    return normalized


def _load_manifest(run_dir: Path) -> Optional[Dict[str, Any]]:
    p = run_dir / "manifest.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {
            "run_id": run_dir.name,
            "status": "invalid_manifest",
            "error": "Manifest could not be read/parsed.",
            "run_dir": str(run_dir),
        }


def _run_status(manifest: Dict[str, Any]) -> str:
    return _norm(manifest.get("status")).lower()


def _run_platform(manifest: Dict[str, Any]) -> str:
    return _norm(manifest.get("platform")).lower()


def _stage_status_map(manifest: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for st in manifest.get("stages") or []:
        if isinstance(st, dict):
            name = _norm(st.get("name"))
            if name:
                out[name] = _norm(st.get("status")).lower()
    return out


def _pick_existing(run_dir: Path, candidates: List[str]) -> Optional[Path]:
    for name in candidates:
        p = run_dir / "output" / name
        if p.exists():
            return p
    return None


def _driver_identity(row: Dict[str, str]) -> Tuple[str, str, Dict[str, str]]:
    """Return (identity_key, basis, meta)."""
    sha = _preferred_hash(row)
    display = _first_value(row, NAME_FIELDS)
    name = _norm_name(display)
    if sha:
        return f"sha256:{sha}", "sha256", {"sha256": sha, "name": display}
    if name:
        return f"name:{name}", "name_only", {"sha256": "", "name": display}
    return "", "missing_identifier", {"sha256": "", "name": display}


def _driver_display(row: Dict[str, str]) -> str:
    for k in ["Name", "ServiceName", "DriverName", "Driver", "DisplayName", "Path"]:
        v = _norm(row.get(k))
        if v:
            return v
    return "(unknown driver)"


def _row_projection(row: Dict[str, str], fields: List[str]) -> Dict[str, str]:
    return {f: _norm(row.get(f)) for f in fields if f in row or _norm(row.get(f))}


def _index_rows(rows: List[Dict[str, str]], id_fn) -> Tuple[Dict[str, Dict[str, str]], List[Dict[str, Any]], Dict[str, int]]:
    indexed: Dict[str, Dict[str, str]] = {}
    duplicates: List[Dict[str, Any]] = []
    unkeyed = 0
    for row in rows:
        key, basis, meta = id_fn(row)
        if not key:
            unkeyed += 1
            duplicates.append({"reason": "missing_identifier", "identity_basis": basis, "identity": meta, "row": row})
            continue
        if key in indexed:
            duplicates.append({"reason": "duplicate_identity", "identity_basis": basis, "identity": meta, "row": row})
            continue
        indexed[key] = row
    return indexed, duplicates, {"unkeyed": unkeyed, "duplicates": len(duplicates)}


def _diff_maps(base: Dict[str, Dict[str, str]], target: Dict[str, Dict[str, str]], compare_fields: List[str], label_fields: List[str]) -> Dict[str, Any]:
    base_keys = set(base.keys())
    target_keys = set(target.keys())
    added_keys = sorted(target_keys - base_keys)
    removed_keys = sorted(base_keys - target_keys)
    common = sorted(base_keys & target_keys)
    modified = []
    unchanged = 0
    for k in common:
        b = base[k]
        t = target[k]
        changes = {}
        fields = compare_fields or sorted(set(b.keys()) | set(t.keys()))
        for f in fields:
            bv = _norm(b.get(f))
            tv = _norm(t.get(f))
            if bv != tv:
                changes[f] = {"from": bv, "to": tv}
        if changes:
            item = {"identity_key": k, "changes": changes}
            for lf in label_fields:
                if _norm(t.get(lf)) or _norm(b.get(lf)):
                    item[lf] = _norm(t.get(lf)) or _norm(b.get(lf))
            modified.append(item)
        else:
            unchanged += 1
    def _pack(keys: List[str], source: Dict[str, Dict[str, str]]) -> List[Dict[str, Any]]:
        out = []
        for k in keys:
            row = source[k]
            item = {"identity_key": k}
            for lf in label_fields:
                if _norm(row.get(lf)):
                    item[lf] = _norm(row.get(lf))
            item["row"] = row
            out.append(item)
        return out
    return {
        "added": _pack(added_keys, target),
        "removed": _pack(removed_keys, base),
        "modified": modified,
        "counts": {
            "added": len(added_keys),
            "removed": len(removed_keys),
            "modified": len(modified),
            "unchanged": unchanged,
            "base_total": len(base),
            "target_total": len(target),
        },
    }


class ComparisonService:
    def __init__(self, config: Optional[MonitorConfig] = None):
        self.config = config or MonitorConfig.from_env()
        self.config.ensure_dirs()

    def _runs_root(self) -> Path:
        return self.config.runs_dir

    def _validate_run_id(self, run_id: str) -> bool:
        return bool(run_id) and "/" not in run_id and "\\" not in run_id and ".." not in run_id

    def _get_run_dir(self, run_id: str) -> Optional[Path]:
        if not self._validate_run_id(run_id):
            return None
        p = self._runs_root() / run_id
        return p if p.exists() and p.is_dir() else None

    def list_manifests(self, limit: int = 200) -> List[Dict[str, Any]]:
        root = self._runs_root()
        if not root.exists():
            return []
        items = []
        for mp in root.glob("*/manifest.json"):
            m = _load_manifest(mp.parent)
            if m:
                items.append(m)
        items.sort(key=lambda m: str(m.get("started_at") or m.get("created_at") or ""), reverse=True)
        return items[: max(1, min(limit, 500))]

    def _latest_successful_manifest(self) -> Optional[Dict[str, Any]]:
        for m in self.list_manifests(limit=200):
            st = _run_status(m)
            if st in {"success", "completed"}:
                return m
        return None

    def _previous_manifest(self, target_run_id: str) -> Optional[Dict[str, Any]]:
        manifests = self.list_manifests(limit=500)
        # manifests are newest first
        found = False
        for m in manifests:
            rid = _norm(m.get("run_id"))
            if found:
                if _run_status(m) in {"success", "completed"}:
                    return m
                continue
            if rid == target_run_id:
                found = True
        return None

    def _domain_available(self, manifest: Dict[str, Any], domain: str, file_path: Optional[Path]) -> Tuple[bool, str]:
        status = _run_status(manifest)
        stages = _stage_status_map(manifest)
        platform = _run_platform(manifest)
        if status in {"invalid_manifest"}:
            return False, "run manifest is invalid"
        if status not in {"success", "completed"}:
            return False, f"run did not complete successfully (status: {status or 'unknown'})"
        for stage_name in DOMAIN_REQUIRED_STAGES.get(domain, ()):
            stage_status = stages.get(stage_name)
            if stage_status != "success":
                return False, f"required stage '{stage_name}' did not succeed (status: {stage_status or 'missing'})"
        # domain-specific gates
        if domain == "drivers":
            if platform != "win32":
                # On non-Windows, discovery/metadata are expected to be skipped and outputs may be absent.
                if file_path is None:
                    return False, f"driver inventory unavailable on platform '{platform or 'unknown'}' (discovery skipped or not run)"
            if stages.get("driver_discovery") in {"failed", "timeout"} and file_path is None:
                return False, "driver discovery stage failed and no driver output exists"
            if file_path is None:
                return False, "driver output file not found for this run"
            return True, "ok"
        if domain == "blocklist":
            if stages.get("microsoft_blocklist") in {"failed", "timeout"} and file_path is None:
                return False, "blocklist stage failed and no output exists"
            if file_path is None:
                return False, "blocklist output file not found for this run"
            return True, "ok"
        if domain in {"cves", "nvd_evidence", "validated_cves", "applicability"}:
            # CVE pipeline may be skipped/failed upstream; don't claim no changes if missing.
            if file_path is None:
                return False, "CVE evidence output file not found for this run"
            return True, "ok"
        if domain == "risk":
            if file_path is None:
                return False, "risk assessment output file not found for this run"
            return True, "ok"
        return (file_path is not None), "ok" if file_path is not None else "output file not found"

    def compare_runs(self, base_run_id: str, target_run_id: str, driver_filter: Optional[str] = None) -> Dict[str, Any]:
        if not self._validate_run_id(base_run_id) or not self._validate_run_id(target_run_id):
            return {"found": False, "error": "Invalid run ID.", "status": "invalid_input"}

        base_dir = self._get_run_dir(base_run_id)
        target_dir = self._get_run_dir(target_run_id)
        if base_dir is None or target_dir is None:
            return {"found": False, "error": "One or both runs were not found.", "status": "not_found", "base_run_id": base_run_id, "target_run_id": target_run_id}

        base_manifest = _load_manifest(base_dir) or {"run_id": base_run_id, "status": "missing_manifest"}
        target_manifest = _load_manifest(target_dir) or {"run_id": target_run_id, "status": "missing_manifest"}
        base_platform = _run_platform(base_manifest)
        target_platform = _run_platform(target_manifest)

        warnings: List[str] = []
        incomplete_reasons: List[str] = []
        comparable = True
        base_status = _run_status(base_manifest)
        target_status = _run_status(target_manifest)
        if base_status not in {"success", "completed"} or target_status not in {"success", "completed"}:
            comparable = False
            incomplete_reasons.append(
                "Both runs must be completed successfully; "
                f"base status is {base_status or 'unknown'} and target status is {target_status or 'unknown'}."
            )
        if not base_platform or not target_platform:
            comparable = False
            incomplete_reasons.append("Run platform is missing; comparison cannot be verified as platform-comparable.")
        elif base_platform != target_platform:
            comparable = False
            incomplete_reasons.append(
                f"Runs are from different platforms ({base_platform} vs {target_platform}); comparison marked incomplete to avoid false changes."
            )

        # select files
        base_drivers = _pick_existing(base_dir, [DRIVERS_ENRICHED_CSV])
        target_drivers = _pick_existing(target_dir, [DRIVERS_ENRICHED_CSV])
        base_blocklist = _pick_existing(base_dir, [BLOCKLIST_CSV])
        target_blocklist = _pick_existing(target_dir, [BLOCKLIST_CSV])
        base_nvd = _pick_existing(base_dir, [NVD_CSV])
        target_nvd = _pick_existing(target_dir, [NVD_CSV])
        base_validated = _pick_existing(base_dir, [VALIDATED_CVE_CSV])
        target_validated = _pick_existing(target_dir, [VALIDATED_CVE_CSV])
        base_applicability = _pick_existing(base_dir, [APPLICABILITY_CSV])
        target_applicability = _pick_existing(target_dir, [APPLICABILITY_CSV])
        base_cves = _pick_existing(base_dir, [DRIVER_LEVEL_CSV])
        target_cves = _pick_existing(target_dir, [DRIVER_LEVEL_CSV])
        base_risk = _pick_existing(base_dir, [RISK_ASSESSMENT_CSV])
        target_risk = _pick_existing(target_dir, [RISK_ASSESSMENT_CSV])

        result: Dict[str, Any] = {
            "found": True,
            "status": "ok",
            "comparable": comparable,
            "incomplete": False,
            "base_run": {
                "run_id": base_run_id,
                "status": base_manifest.get("status"),
                "platform": base_manifest.get("platform"),
                "started_at": base_manifest.get("started_at"),
                "ended_at": base_manifest.get("ended_at"),
                "run_dir": str(base_dir),
            },
            "target_run": {
                "run_id": target_run_id,
                "status": target_manifest.get("status"),
                "platform": target_manifest.get("platform"),
                "started_at": target_manifest.get("started_at"),
                "ended_at": target_manifest.get("ended_at"),
                "run_dir": str(target_dir),
            },
            "warnings": warnings,
            "incomplete_reasons": incomplete_reasons,
            "domains": {},
            "summary": {},
            "driver_filter": driver_filter,
        }

        def domain_result(domain: str, base_file: Optional[Path], target_file: Optional[Path], compare_fn):
            b_ok, b_reason = self._domain_available(base_manifest, domain, base_file)
            t_ok, t_reason = self._domain_available(target_manifest, domain, target_file)
            dom: Dict[str, Any] = {
                "domain": domain,
                "base_file": base_file.name if base_file else None,
                "target_file": target_file.name if target_file else None,
                "base_available": b_ok,
                "target_available": t_ok,
                "base_reason": b_reason,
                "target_reason": t_reason,
                "incomplete": False,
                "comparable": comparable,
            }
            if not comparable:
                dom["incomplete"] = True
                dom["message"] = "Comparison skipped because runs are not compatible completed runs or their platforms differ."
                result["domains"][domain] = dom
                return
            if not b_ok or not t_ok:
                dom["incomplete"] = True
                dom["message"] = "Comparison incomplete because required run output is unavailable."
                if not b_ok:
                    incomplete_reasons.append(f"{domain}: base run - {b_reason}")
                if not t_ok:
                    incomplete_reasons.append(f"{domain}: target run - {t_reason}")
                result["domains"][domain] = dom
                return
            b_rows, b_err, b_columns = _safe_read_csv(base_file)  # type: ignore[arg-type]
            t_rows, t_err, t_columns = _safe_read_csv(target_file)  # type: ignore[arg-type]
            if b_err or t_err:
                dom["incomplete"] = True
                dom["message"] = "Comparison incomplete because CSV could not be read."
                if b_err: incomplete_reasons.append(f"{domain}: {b_err}")
                if t_err: incomplete_reasons.append(f"{domain}: {t_err}")
                result["domains"][domain] = dom
                return
            b_schema_error = _schema_error(domain, b_columns)
            t_schema_error = _schema_error(domain, t_columns)
            if b_schema_error or t_schema_error:
                dom["incomplete"] = True
                dom["message"] = "Comparison incomplete because a CSV schema is missing required columns."
                if b_schema_error:
                    incomplete_reasons.append(f"{domain}: base run - {b_schema_error}")
                if t_schema_error:
                    incomplete_reasons.append(f"{domain}: target run - {t_schema_error}")
                result["domains"][domain] = dom
                return

            domain_diff = compare_fn(b_rows, t_rows)
            dom.update(domain_diff)
            unkeyed = 0
            if domain in {"cves", "nvd_evidence", "validated_cves", "applicability"}:
                unkeyed = sum((domain_diff.get("unkeyed_rows") or {}).values())
                unkeyed += int(domain_diff.get("invalid_cve_rows") or 0)
            else:
                unkeyed = sum(
                    int((domain_diff.get("duplicate_counts") or {}).get(run, {}).get("unkeyed") or 0)
                    for run in ("base", "target")
                )
            if unkeyed:
                dom["incomplete"] = True
                dom["message"] = "Comparison incomplete because one or more rows lack a valid identity or CVE identifier."
                incomplete_reasons.append(f"{domain}: {unkeyed} row(s) lack a valid identity or required identifier")
            result["domains"][domain] = dom

        def compare_drivers(base_rows: List[Dict[str, str]], target_rows: List[Dict[str, str]]):
            base_rows = [_canonical_driver_row(row) for row in base_rows]
            target_rows = [_canonical_driver_row(row) for row in target_rows]
            b_idx, b_dups, b_meta = _index_rows(base_rows, _driver_identity)
            t_idx, t_dups, t_meta = _index_rows(target_rows, _driver_identity)
            fields = [
                "Name", "DisplayName", "State", "StartMode", "Started", "Status",
                "ServiceType", "PathName", "ResolvedPath", "PathExists", "SHA256",
                "FileVersion", "ProductVersion", "CompanyName", "ProductName",
                "OriginalFilename", "SignatureStatus", "SignerSubject", "Thumbprint",
            ]
            diff = _diff_maps(b_idx, t_idx, fields, ["Name", "SHA256", "ResolvedPath"])
            # Never interpret missing source data as removed driver; if a domain was available we still compare rows.
            # Add identity metadata
            for bucket in ["added", "removed"]:
                for item in diff[bucket]:
                    key = item["identity_key"]
                    item["identity_basis"] = "sha256" if key.startswith("sha256:") else "name_only"
                    item["driver_name"] = _first_value(item.get("row") or {}, NAME_FIELDS)
                    item["sha256"] = _preferred_hash(item.get("row") or {})
            for item in diff["modified"]:
                item["identity_basis"] = "sha256" if item["identity_key"].startswith("sha256:") else "name_only"
                item["driver_name"] = _first_value(item, NAME_FIELDS)
                item["sha256"] = _preferred_hash(item)
            # driver filter
            if driver_filter:
                diff = _filter_driver_diff(diff, driver_filter)
            return {
                **diff,
                "duplicate_records": {"base": b_dups[:50], "target": t_dups[:50]},
                "duplicate_counts": {"base": b_meta, "target": t_meta},
                "notes": [
                    "Drivers are matched by SHA256 when valid; otherwise by normalized driver/service name (name_only).",
                    "Missing hashes are not treated as removed drivers; name-only matches are flagged.",
                ],
            }

        def compare_blocklist(base_rows: List[Dict[str, str]], target_rows: List[Dict[str, str]]):
            base_rows = [_canonical_blocklist_row(row) for row in base_rows]
            target_rows = [_canonical_blocklist_row(row) for row in target_rows]
            # Key by sha256 when possible else driver name
            def key_fn(row: Dict[str, str]):
                sha = _preferred_hash(row)
                display = _first_value(row, NAME_FIELDS)
                name = _norm_name(display)
                if sha:
                    return f"sha256:{sha}", "sha256", {"sha256": sha, "name": display}
                if name:
                    return f"name:{name}", "name_only", {"sha256": "", "name": display}
                return "", "missing_identifier", {"sha256": "", "name": display}
            b_idx, b_dups, b_meta = _index_rows(base_rows, key_fn)
            t_idx, t_dups, t_meta = _index_rows(target_rows, key_fn)
            fields = ["Name", "SHA256", "AnalysisStatus", "MatchedRuleID", "MatchedFriendlyName"]
            diff = _diff_maps(b_idx, t_idx, fields, ["Name", "SHA256", "AnalysisStatus"])
            for bucket in ["added","removed"]:
                for item in diff[bucket]:
                    row = item.get("row") or {}
                    item["driver_name"] = _first_value(row, NAME_FIELDS)
                    item["sha256"] = _preferred_hash(row)
                    item["identity_basis"] = "sha256" if item["identity_key"].startswith("sha256:") else "name_only"
            for item in diff["modified"]:
                item["driver_name"] = _first_value(item, NAME_FIELDS)
                item["sha256"] = _preferred_hash(item)
                item["identity_basis"] = "sha256" if item["identity_key"].startswith("sha256:") else "name_only"
            if driver_filter:
                diff = _filter_driver_diff(diff, driver_filter)
            return {
                **diff,
                "duplicate_records": {"base": b_dups[:50], "target": t_dups[:50]},
                "duplicate_counts": {"base": b_meta, "target": t_meta},
                "notes": ["Driver identity prefers valid SHA256; normalized driver name is the documented fallback."],
            }

        def compare_cves(base_rows: List[Dict[str, str]], target_rows: List[Dict[str, str]]):
            base_rows = [_canonical_cve_row(row) for row in base_rows]
            target_rows = [_canonical_cve_row(row) for row in target_rows]
            # Group CVEs by driver identity.
            def drv_key(row: Dict[str, str]):
                sha = _preferred_hash(row)
                display = _first_value(row, NAME_FIELDS)
                name = _norm_name(display)
                if sha:
                    return f"sha256:{sha}", "sha256", {"sha256": sha, "name": display}
                if name:
                    return f"name:{name}", "name_only", {"sha256": "", "name": display}
                return "", "missing_identifier", {"sha256": "", "name": display}

            def build(rows: List[Dict[str, str]]):
                grouped: Dict[str, Dict[str, Any]] = {}
                unkeyed = []
                invalid_cve_rows = 0
                for row in rows:
                    key, basis, meta = drv_key(row)
                    cve = _norm(row.get("CVE_ID"))
                    if not cve:
                        if _norm(row.get("AnalysisStatus")).upper() in {
                            "NO_CVE_KEYWORD_MATCH",
                            "NOT_SEARCHED",
                            "NOT_SEARCHED_OR_NO_SEARCH_TERM",
                        }:
                            continue
                        invalid_cve_rows += 1
                        continue
                    if not key:
                        unkeyed.append(row)
                        continue
                    g = grouped.setdefault(key, {"identity_key": key, "identity_basis": basis, "driver_name": meta.get("name",""), "sha256": meta.get("sha256",""), "cves": {}})
                    g["cves"][cve.upper()] = {
                        "cve_id": cve.upper(),
                        "severity": _norm(row.get("Severity")),
                        "cvss": _norm(row.get("CVSSScore")),
                        "verdict": _norm(row.get("DriverLevelAssessment")),
                        "confidence": _norm(row.get("Confidence") or row.get("DriverLevelConfidence")),
                        "analysis_status": _norm(row.get("AnalysisStatus")),
                        "validation_status": _norm(row.get("ValidationStatus")),
                        "applicability_status": _norm(row.get("ApplicabilityStatus")),
                        "cpe_criteria": _norm(row.get("CPECriteria")),
                        "confirmed_vulnerable": _norm(row.get("ConfirmedVulnerable")),
                        "human_review_required": _norm(row.get("HumanReviewRequired")),
                        "description": _norm(row.get("Description")),
                    }
                return grouped, unkeyed, invalid_cve_rows

            b_grp, b_unkeyed, b_invalid = build(base_rows)
            t_grp, t_unkeyed, t_invalid = build(target_rows)
            added = []
            removed = []
            modified = []
            for key in sorted(set(t_grp) - set(b_grp)):
                g = t_grp[key]
                for cve in sorted(g["cves"]):
                    added.append({"identity_key": key, "identity_basis": g["identity_basis"], "driver_name": g["driver_name"], "sha256": g["sha256"], "cve_id": cve, "details": g["cves"][cve]})
            for key in sorted(set(b_grp) - set(t_grp)):
                g = b_grp[key]
                for cve in sorted(g["cves"]):
                    removed.append({"identity_key": key, "identity_basis": g["identity_basis"], "driver_name": g["driver_name"], "sha256": g["sha256"], "cve_id": cve, "details": g["cves"][cve]})
            for key in sorted(set(b_grp) & set(t_grp)):
                b = b_grp[key]["cves"]
                t = t_grp[key]["cves"]
                for cve in sorted(set(t) - set(b)):
                    g = t_grp[key]
                    added.append({"identity_key": key, "identity_basis": g["identity_basis"], "driver_name": g["driver_name"], "sha256": g["sha256"], "cve_id": cve, "details": t[cve]})
                for cve in sorted(set(b) - set(t)):
                    g = b_grp[key]
                    removed.append({"identity_key": key, "identity_basis": g["identity_basis"], "driver_name": g["driver_name"], "sha256": g["sha256"], "cve_id": cve, "details": b[cve]})
                for cve in sorted(set(b) & set(t)):
                    if b[cve] != t[cve]:
                        g = t_grp[key]
                        changes = {}
                        for f in [
                            "severity", "cvss", "verdict", "confidence", "analysis_status",
                            "validation_status", "applicability_status", "cpe_criteria",
                            "confirmed_vulnerable", "human_review_required", "description",
                        ]:
                            if _norm(b[cve].get(f)) != _norm(t[cve].get(f)):
                                changes[f] = {"from": _norm(b[cve].get(f)), "to": _norm(t[cve].get(f))}
                        if changes:
                            modified.append({"identity_key": key, "identity_basis": g["identity_basis"], "driver_name": g["driver_name"], "sha256": g["sha256"], "cve_id": cve, "changes": changes})

            out = {
                "added": added,
                "removed": removed,
                "modified": modified,
                "counts": {
                    "added": len(added),
                    "removed": len(removed),
                    "modified": len(modified),
                    "base_driver_cve_groups": len(b_grp),
                    "target_driver_cve_groups": len(t_grp),
                    "base_rows": len(base_rows),
                    "target_rows": len(target_rows),
                },
                "notes": [
                    "CVE changes are compared by driver identity + CVE ID using actual run output files.",
                    "CVE associations are evidence records; potential or proxy matches are not confirmed vulnerabilities.",
                    "Missing driver identifiers on CVE rows are reported as incomplete evidence; rows are not fabricated.",
                    "Driver identity prefers valid SHA256; normalized driver name is the documented fallback.",
                ],
                "unkeyed_rows": {"base": len(b_unkeyed), "target": len(t_unkeyed)},
                "invalid_cve_rows": b_invalid + t_invalid,
            }
            if driver_filter:
                out = _filter_cve_diff(out, driver_filter)
            return out

        def compare_risk(base_rows: List[Dict[str, str]], target_rows: List[Dict[str, str]]):
            base_rows = [_canonical_risk_row(row) for row in base_rows]
            target_rows = [_canonical_risk_row(row) for row in target_rows]
            def key_fn(row: Dict[str, str]):
                sha = _preferred_hash(row)
                display = _first_value(row, NAME_FIELDS)
                name = _norm_name(display)
                if sha:
                    return f"sha256:{sha}", "sha256", {"sha256": sha, "name": display}
                if name:
                    return f"name:{name}", "name_only", {"sha256": "", "name": display}
                return "", "missing_identifier", {"sha256": "", "name": display}
            b_idx, b_dups, b_meta = _index_rows(base_rows, key_fn)
            t_idx, t_dups, t_meta = _index_rows(target_rows, key_fn)
            fields = [
                "Name", "SHA256", "DriverSHA256", "RiskPriorityScore", "RiskCategory",
                "RiskLevel", "BlocklistAssessment", "BlocklistMatch", "UniqueCVECount",
                "CVEIDs", "HighestCVSSScore", "HighestCVESeverity",
                "DriverLevelCVEAssessment", "SignatureAssessment",
                "RiskAssessmentReason", "HumanReviewRequired", "ConfirmedVulnerable",
            ]
            diff = _diff_maps(b_idx, t_idx, fields, ["Name", "SHA256", "RiskLevel", "RiskPriorityScore"])
            for bucket in ["added","removed"]:
                for item in diff[bucket]:
                    row = item.get("row") or {}
                    item["driver_name"] = _first_value(row, NAME_FIELDS)
                    item["sha256"] = _preferred_hash(row)
                    item["identity_basis"] = "sha256" if item["identity_key"].startswith("sha256:") else "name_only"
            for item in diff["modified"]:
                item["driver_name"] = _first_value(item, NAME_FIELDS)
                item["sha256"] = _preferred_hash(item)
                item["identity_basis"] = "sha256" if item["identity_key"].startswith("sha256:") else "name_only"
            if driver_filter:
                diff = _filter_driver_diff(diff, driver_filter)
            return {
                **diff,
                "duplicate_records": {"base": b_dups[:50], "target": t_dups[:50]},
                "duplicate_counts": {"base": b_meta, "target": t_meta},
                "notes": [
                    "Driver identity prefers valid SHA256; normalized driver name is the documented fallback.",
                    "RiskLevel is normalized from RiskCategory; INCOMPLETE_EVIDENCE is not ranked.",
                ],
            }

        domain_result("drivers", base_drivers, target_drivers, compare_drivers)
        domain_result("blocklist", base_blocklist, target_blocklist, compare_blocklist)
        domain_result("nvd_evidence", base_nvd, target_nvd, compare_cves)
        domain_result("validated_cves", base_validated, target_validated, compare_cves)
        domain_result("applicability", base_applicability, target_applicability, compare_cves)
        domain_result("cves", base_cves, target_cves, compare_cves)
        domain_result("risk", base_risk, target_risk, compare_risk)

        # summarize
        summary = {}
        any_incomplete = False
        for name, dom in result["domains"].items():
            any_incomplete = any_incomplete or bool(dom.get("incomplete"))
            counts = dom.get("counts") or {}
            summary[name] = {
                "incomplete": bool(dom.get("incomplete")),
                "added": counts.get("added", 0),
                "removed": counts.get("removed", 0),
                "modified": counts.get("modified", 0),
            }
        result["incomplete"] = (not comparable) or any_incomplete
        result["summary"] = summary
        if result["incomplete"]:
            result["status"] = "incomplete"
        # de-dup reasons
        dedup = []
        seen = set()
        for r in incomplete_reasons:
            if r not in seen:
                seen.add(r); dedup.append(r)
        result["incomplete_reasons"] = dedup
        return result

    def latest_comparison(self) -> Dict[str, Any]:
        manifests = [m for m in self.list_manifests(limit=500) if _run_status(m) in {"success", "completed"}]
        if len(manifests) < 2:
            return {"found": False, "status": "not_enough_runs", "message": "At least two completed successful runs are required for comparison.", "runs_available": len(manifests)}
        target = manifests[0]
        base = manifests[1]
        return self.compare_runs(_norm(base.get("run_id")), _norm(target.get("run_id")))

    def compare_for_driver(self, driver: str, base_run_id: Optional[str] = None, target_run_id: Optional[str] = None) -> Dict[str, Any]:
        driver = _norm(driver)
        if not driver:
            return {"found": False, "status": "invalid_input", "error": "Driver identifier is required."}
        if base_run_id and target_run_id:
            cmp = self.compare_runs(base_run_id, target_run_id, driver_filter=driver)
        else:
            cmp = self.latest_comparison()
            if not cmp.get("found"):
                return cmp
            # re-run with filter for precision
            cmp = self.compare_runs(cmp["base_run"]["run_id"], cmp["target_run"]["run_id"], driver_filter=driver)
        cmp["driver_filter"] = driver
        return cmp

    def history(self, limit: int = 10) -> Dict[str, Any]:
        manifests = [m for m in self.list_manifests(limit=500) if _run_status(m) in {"success", "completed"}]
        items = []
        for i in range(len(manifests) - 1):
            target = manifests[i]
            base = manifests[i + 1]
            cmp = self.compare_runs(_norm(base.get("run_id")), _norm(target.get("run_id")))
            items.append({
                "base_run_id": _norm(base.get("run_id")),
                "target_run_id": _norm(target.get("run_id")),
                "status": cmp.get("status"),
                "comparable": cmp.get("comparable"),
                "incomplete": cmp.get("incomplete"),
                "summary": cmp.get("summary", {}),
                "incomplete_reasons": cmp.get("incomplete_reasons", []),
            })
            if len(items) >= limit:
                break
        return {"found": True, "items": items, "total": len(items)}


def _filter_driver_diff(diff: Dict[str, Any], driver_filter: str) -> Dict[str, Any]:
    f = driver_filter.strip().lower()
    f_hash = _norm_hash(driver_filter)

    def match(item: Dict[str, Any]) -> bool:
        if f_hash and _norm_hash(item.get("sha256")) == f_hash:
            return True
        name = _norm(item.get("driver_name") or item.get("Name") or item.get("DriverName")).lower()
        key = _norm(item.get("identity_key")).lower()
        row = item.get("row") or {}
        row_name = _norm(row.get("Name") or row.get("DriverName") or row.get("ServiceName")).lower()
        return f in name or f in row_name or f in key

    out = dict(diff)
    for bucket in ["added", "removed", "modified"]:
        out[bucket] = [x for x in diff.get(bucket, []) if match(x)]
    out["counts"] = {
        **(diff.get("counts") or {}),
        "added": len(out["added"]),
        "removed": len(out["removed"]),
        "modified": len(out["modified"]),
        "filtered": True,
    }
    return out


def _filter_cve_diff(diff: Dict[str, Any], driver_filter: str) -> Dict[str, Any]:
    f = driver_filter.strip().lower()
    f_hash = _norm_hash(driver_filter)
    def match(item: Dict[str, Any]) -> bool:
        if f_hash and _norm_hash(item.get("sha256")) == f_hash:
            return True
        name = _norm(item.get("driver_name")).lower()
        key = _norm(item.get("identity_key")).lower()
        cve = _norm(item.get("cve_id")).lower()
        return f in name or f in key or f in cve
    out = dict(diff)
    for bucket in ["added", "removed", "modified"]:
        out[bucket] = [x for x in diff.get(bucket, []) if match(x)]
    out["counts"] = {**(diff.get("counts") or {}), "added": len(out["added"]), "removed": len(out["removed"]), "modified": len(out["modified"]), "filtered": True}
    return out
