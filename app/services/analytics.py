from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from app.services.data_loader import df_records, is_missing_hash, norm_hash, norm_name, safe_float, safe_int, store
from app.services.dashboard_data_service import dashboard_data_service


def _series(df: pd.DataFrame, col: str) -> pd.Series:
    if col in df.columns:
        return df[col].fillna("").astype(str).str.strip()
    return pd.Series([""] * len(df))


def _pick_col(df: pd.DataFrame, *candidates: str) -> Optional[str]:
    for c in candidates:
        if c in df.columns:
            return c
    return None


def _norm_hash_series(df: pd.DataFrame, *cols: str) -> pd.Series:
    for c in cols:
        if c in df.columns:
            return df[c].map(norm_hash)
    return pd.Series([""] * len(df), index=df.index)


def _norm_name_series(df: pd.DataFrame, *cols: str) -> pd.Series:
    for c in cols:
        if c in df.columns:
            return df[c].map(norm_name)
    return pd.Series([""] * len(df), index=df.index)


def _value_counts(df: pd.DataFrame, col: str, empty_label: Optional[str] = None) -> List[Dict[str, Any]]:
    if df.empty or col not in df.columns:
        return []
    s = _series(df, col)
    if empty_label is not None:
        s = s.replace("", empty_label)
    vc = s.value_counts(dropna=False)
    return [{"name": str(k) if str(k) != "" else (empty_label or "(empty)"), "value": int(v)} for k, v in vc.items()]


def _filter_df(df: pd.DataFrame, filters: Dict[str, str]) -> pd.DataFrame:
    if df.empty:
        return df
    out = df
    for key, value in filters.items():
        if value is None or value == "":
            continue
        if key not in out.columns:
            continue
        out = out[_series(out, key).str.lower() == value.lower()]
    return out


def _search_df(df: pd.DataFrame, q: str, columns: List[str]) -> pd.DataFrame:
    if df.empty or not q:
        return df
    ql = q.lower().strip()
    if not ql:
        return df
    mask = pd.Series([False] * len(df), index=df.index)
    for col in columns:
        if col in df.columns:
            mask = mask | _series(df, col).str.lower().str.contains(ql, na=False, regex=False)
    return df[mask]


def paginate(df: pd.DataFrame, page: int, page_size: int, sort_by: Optional[str] = None, sort_dir: str = "asc") -> Dict[str, Any]:
    total = len(df)
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    out = df
    if sort_by and sort_by in out.columns:
        # try numeric sort when sensible
        col = _series(out, sort_by)
        num = pd.to_numeric(col.replace("", pd.NA), errors="coerce")
        if num.notna().sum() > 0 and num.notna().sum() >= max(3, int(len(col) * 0.2)):
            out = out.assign(_sort=num).sort_values("_sort", ascending=(sort_dir.lower() != "desc"), na_position="last").drop(columns=["_sort"])
        else:
            out = out.sort_values(sort_by, ascending=(sort_dir.lower() != "desc"), na_position="last", key=lambda s: s.astype(str).str.lower())
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, total_pages)
    start = (page - 1) * page_size
    end = start + page_size
    items = df_records(out.iloc[start:end])
    return {"items": items, "total": total, "page": page, "page_size": page_size, "total_pages": total_pages}


def _cve_reporting_metrics(nvd: pd.DataFrame, validated: pd.DataFrame, driver_level: pd.DataFrame) -> Dict[str, int]:
    def unique_cves(df: pd.DataFrame) -> int:
        return int(_series(df, "CVE_ID").replace("", pd.NA).dropna().nunique()) if "CVE_ID" in df.columns else 0

    def driver_cve_pairs(df: pd.DataFrame, mask: Optional[pd.Series] = None) -> set[tuple[str, str]]:
        pairs = set()
        if df.empty or "CVE_ID" not in df.columns:
            return pairs
        rows = df_records(df.loc[mask] if mask is not None else df)
        for row in rows:
            cve_id = str(row.get("CVE_ID") or "").strip().upper()
            sha = norm_hash(row.get("DriverSHA256") or row.get("SHA256"))
            name = norm_name(row.get("DriverName") or row.get("Name"))
            identity = sha or name
            if cve_id and identity:
                pairs.add((identity, cve_id))
        return pairs

    validation_status = _series(validated, "ValidationStatus").str.upper()
    potential_mask = validation_status.str.startswith("POTENTIAL_") & validation_status.str.endswith("_REQUIRES_REVIEW")
    confirmed_mask = _series(driver_level, "ConfirmedVulnerable").str.upper() == "YES"
    return {
        "total_unique_cves": unique_cves(nvd),
        "total_cve_records": len(nvd),
        "validated_unique_cves": unique_cves(validated),
        "potential_cve_driver_matches": len(driver_cve_pairs(validated, potential_mask)),
        "confirmed_driver_vulnerabilities": len(driver_cve_pairs(driver_level, confirmed_mask)),
    }


RISK_DISTRIBUTION_CATEGORIES = (
    ("CRITICAL_INVESTIGATION_PRIORITY", "Critical investigation priority"),
    ("HIGH_INVESTIGATION_PRIORITY", "High investigation priority"),
    ("MEDIUM_INVESTIGATION_PRIORITY", "Medium investigation priority"),
    ("LOW_INVESTIGATION_PRIORITY", "Low investigation priority"),
    ("INCOMPLETE_EVIDENCE", "Incomplete evidence"),
    ("NO_DIRECT_RISK_SIGNAL_FOUND", "No direct risk signal found"),
)


def _status_counts(df: pd.DataFrame, column: str) -> Dict[str, int]:
    if df.empty or column not in df.columns:
        return {}
    return {
        str(status): int(count)
        for status, count in _series(df, column).replace("", "(empty)").value_counts().items()
    }


def _pipeline_row_counter(df: pd.DataFrame) -> Counter:
    rows = Counter()
    for row in df_records(df):
        sha = norm_hash(row.get("DriverSHA256") or row.get("SHA256"))
        name = norm_name(row.get("DriverName") or row.get("Name"))
        identity = sha or name or "(missing identity)"
        rows[(
            identity,
            str(row.get("CVE_ID") or "").strip().upper(),
            norm_name(row.get("SearchTerm")),
            str(row.get("AnalysisStatus") or "").strip().upper(),
            str(row.get("ValidationStatus") or "").strip().upper(),
            str(row.get("ApplicabilityStatus") or "").strip().upper(),
        )] += 1
    return rows


def _hash_cve_counter(df: pd.DataFrame) -> Tuple[Counter, int]:
    pairs = Counter()
    unlinked = 0
    for row in df_records(df):
        sha = norm_hash(row.get("DriverSHA256") or row.get("SHA256"))
        cve_id = str(row.get("CVE_ID") or "").strip().upper()
        if not sha or not cve_id:
            unlinked += 1
            continue
        pairs[(sha, cve_id)] += 1
    return pairs, unlinked


def _cve_pipeline_overview(source_statuses: List[Dict[str, Any]]) -> Dict[str, Any]:
    source_by_key = {source["key"]: source for source in source_statuses}
    frames = {
        key: store.df(key)
        for key in (
            "nvd", "validated_cve", "applicability", "non_driver",
            "excluded_candidates", "cve_evidence", "driver_level",
            "duplicate_driver_cve_records",
        )
    }

    def available(key: str) -> bool:
        return bool(source_by_key.get(key, {}).get("available"))

    def stage(
        key: str,
        label: str,
        source_key: str,
        *,
        count: Optional[int] = None,
        status_column: Optional[str] = None,
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        source = source_by_key.get(source_key, {})
        is_available = bool(source.get("available"))
        df = frames.get(source_key, pd.DataFrame())
        return {
            "key": key,
            "label": label,
            "source_file": source.get("filename"),
            "available": is_available,
            "record_count": (count if count is not None else len(df)) if is_available else None,
            "status_counts": _status_counts(df, status_column) if is_available and status_column else {},
            "note": note,
        }

    nvd = frames["nvd"]
    if "CVE_ID" in nvd.columns:
        nvd_candidate_count = int(_series(nvd, "CVE_ID").ne("").sum())
    else:
        nvd_candidate_count = 0
    stages = [
        stage(
            "nvd_candidates",
            "NVD candidate CVE rows",
            "nvd",
            count=nvd_candidate_count,
            status_column="AnalysisStatus",
            note="Rows with a non-empty CVE_ID; keyword/CPE matches still require validation.",
        ),
        stage(
            "validated_records",
            "Validation output rows",
            "validated_cve",
            status_column="ValidationStatus",
            note="Includes no-match and unsearched rows; see status counts before interpreting as CVEs.",
        ),
        stage(
            "applicability_records",
            "Applicability output rows",
            "applicability",
            status_column="ApplicabilityStatus",
            note="Applicability review is not proof of driver vulnerability.",
        ),
        stage(
            "retained_candidates",
            "Retained identity-review candidates",
            "non_driver",
            status_column="CandidateReviewStatus",
            note="This configured source is candidate_review.csv, not a distinct non-driver CVE dataset.",
        ),
        stage(
            "excluded_candidates",
            "Excluded candidate rows",
            "excluded_candidates",
            status_column="CandidateReviewStatus",
        ),
        stage(
            "cve_evidence",
            "CVE evidence rows",
            "cve_evidence",
            status_column="EvidenceAssessment",
            note="NVD evidence records; driver applicability remains a separate assessment.",
        ),
        stage(
            "driver_level_evidence",
            "Driver-level evidence rows",
            "driver_level",
            status_column="DriverLevelAssessment",
            note="Assessment records; confirmation requires the pipeline's explicit confirmation field.",
        ),
        {
            "key": "non_driver_cves",
            "label": "Non-driver CVE records",
            "source_file": None,
            "available": False,
            "record_count": None,
            "status_counts": {},
            "note": "The current pipeline does not produce a separate non-driver CVE output file.",
        },
        stage(
            "duplicate_driver_cve_records",
            "Duplicate driver-CVE pair groups",
            "duplicate_driver_cve_records",
            note="An available empty file means no duplicate pairs were recorded.",
        ),
    ]

    checks: List[Dict[str, Any]] = []
    warnings: List[str] = []

    def add_check(name: str, keys: Tuple[str, ...], matches: Optional[bool], details: str) -> None:
        if not all(available(key) for key in keys):
            check_status = "unavailable"
        else:
            check_status = "matched" if matches else "discrepancy"
            if not matches:
                warnings.append(f"{name}: {details}")
        checks.append({"name": name, "status": check_status, "details": details})

    nvd_rows = len(frames["nvd"])
    validation_rows = len(frames["validated_cve"])
    applicability_rows = len(frames["applicability"])
    candidate_rows = len(frames["non_driver"])
    excluded_rows = len(frames["excluded_candidates"])
    add_check(
        "NVD to validation row count",
        ("nvd", "validated_cve"),
        nvd_rows == validation_rows,
        f"NVD rows={nvd_rows}; validation rows={validation_rows}.",
    )
    add_check(
        "Validation to applicability row count",
        ("validated_cve", "applicability"),
        validation_rows == applicability_rows,
        f"Validation rows={validation_rows}; applicability rows={applicability_rows}.",
    )
    partition_matches = (
        _pipeline_row_counter(frames["applicability"])
        == _pipeline_row_counter(frames["non_driver"]) + _pipeline_row_counter(frames["excluded_candidates"])
    )
    add_check(
        "Applicability candidate partition",
        ("applicability", "non_driver", "excluded_candidates"),
        partition_matches,
        f"Applicability rows={applicability_rows}; retained candidates={candidate_rows}; excluded rows={excluded_rows}.",
    )

    candidate_pairs, candidate_unlinked = _hash_cve_counter(frames["non_driver"])
    evidence_pairs, evidence_unlinked = _hash_cve_counter(frames["cve_evidence"])
    driver_level_pairs, driver_level_unlinked = _hash_cve_counter(frames["driver_level"])
    add_check(
        "Candidate to CVE evidence SHA256/CVE linkage",
        ("non_driver", "cve_evidence"),
        candidate_pairs == evidence_pairs and candidate_unlinked == evidence_unlinked == 0,
        f"Candidate pairs={sum(candidate_pairs.values())}; evidence pairs={sum(evidence_pairs.values())}; "
        f"unlinked rows={candidate_unlinked}/{evidence_unlinked}.",
    )
    add_check(
        "Candidate to driver-level SHA256/CVE linkage",
        ("non_driver", "driver_level"),
        candidate_pairs == driver_level_pairs and candidate_unlinked == driver_level_unlinked == 0,
        f"Candidate pairs={sum(candidate_pairs.values())}; driver-level pairs={sum(driver_level_pairs.values())}; "
        f"unlinked rows={candidate_unlinked}/{driver_level_unlinked}.",
    )

    check_statuses = [check["status"] for check in checks]
    if "discrepancy" in check_statuses:
        reconciliation_status = "discrepancy"
    elif "unavailable" in check_statuses:
        reconciliation_status = "unavailable"
    else:
        reconciliation_status = "reconciled"
    return {
        "stages": stages,
        "reconciliation": {
            "status": reconciliation_status,
            "checks": checks,
            "warnings": warnings,
            "interpretation": "Pipeline-stage row counts overlap and must not be summed. Only the retained/excluded split is expected to partition applicability rows.",
        },
    }


def overview() -> Dict[str, Any]:
    source_statuses = store.status_list()
    source_by_key = {source["key"]: source for source in source_statuses}
    enriched = store.df("drivers_enriched")
    drivers = enriched if not enriched.empty else store.df("drivers")
    blocklist = store.df("blocklist")
    nvd = store.df("nvd")
    risk = store.df("risk")
    evidence = store.df("driver_level")
    driver_source_available = bool(
        source_by_key.get("drivers_enriched", {}).get("available")
        or source_by_key.get("drivers", {}).get("available")
    )
    blocklist_available = bool(source_by_key.get("blocklist", {}).get("available"))
    nvd_available = bool(source_by_key.get("nvd", {}).get("available"))
    risk_available = bool(source_by_key.get("risk", {}).get("available"))

    total = len(drivers)
    state = _series(drivers, "State").str.lower() if not drivers.empty else pd.Series(dtype=str)
    running = int((state == "running").sum()) if not drivers.empty else 0
    stopped = int((state == "stopped").sum()) if not drivers.empty else 0

    sha_col = "SHA256" if "SHA256" in drivers.columns else ("DriverSHA256" if "DriverSHA256" in drivers.columns else None)
    if sha_col:
        sha = drivers[sha_col]
        missing_sha = int(sha.map(is_missing_hash).sum())
        valid_sha = total - missing_sha
    else:
        missing_sha = 0
        valid_sha = 0

    exists_col = "PathExists" if "PathExists" in drivers.columns else None
    if exists_col:
        missing_files = int((_series(drivers, exists_col).str.lower().isin(["no", "false", "0", "missing"])).sum())
    else:
        missing_files = 0

    cve_col = "CVE_ID" if "CVE_ID" in nvd.columns else None
    cve_metrics = _cve_reporting_metrics(nvd, store.df("validated_cve"), evidence)
    total_cve_records = cve_metrics["total_cve_records"]
    unique_cves = cve_metrics["total_unique_cves"]
    nvd_candidate_records = (
        int(_series(nvd, cve_col).ne("").sum())
        if cve_col and nvd_available
        else 0
    )

    bl_col = "AnalysisStatus" if "AnalysisStatus" in blocklist.columns else None
    if bl_col:
        s = _series(blocklist, bl_col).str.upper()
        potential_matches = int((s.str.contains("MATCH", na=False) & ~s.str.contains("NO_", na=False) & ~s.str.contains("MISSING", na=False) & ~s.str.contains("INVALID", na=False)).sum())
    else:
        potential_matches = 0

    manual_review = 0
    incomplete = 0
    if not risk.empty:
        if "HumanReviewRequired" in risk.columns:
            manual_review = int(_series(risk, "HumanReviewRequired").str.upper().isin(["YES", "TRUE", "1"]).sum())
        # Primary source: risk category assigned by risk engine (evidence completeness classification).
        if "RiskCategory" in risk.columns:
            incomplete = int((_series(risk, "RiskCategory").str.upper() == "INCOMPLETE_EVIDENCE").sum())
        else:
            # Fallback for older schemas: infer from CVE/blocklist evidence fields.
            cve_incomplete = _series(risk, "DriverLevelCVEAssessment").str.upper().str.contains("INCOMPLETE|UNAVAILABLE|UNKNOWN", na=False) if "DriverLevelCVEAssessment" in risk.columns else pd.Series([False] * len(risk))
            bl_incomplete = _series(risk, "BlocklistAssessment").str.upper().str.contains("INCOMPLETE|UNAVAILABLE|UNKNOWN|HASH_UNAVAILABLE", na=False) if "BlocklistAssessment" in risk.columns else pd.Series([False] * len(risk))
            incomplete = int((cve_incomplete | bl_incomplete).sum())
    risk_categories = _series(risk, "RiskCategory").str.upper()
    risk_category_counts = {
        key: int((risk_categories == key).sum())
        for key, _ in RISK_DISTRIBUTION_CATEGORIES
    }
    known_risk_categories = {key for key, _ in RISK_DISTRIBUTION_CATEGORIES}
    other_risk_categories = int((~risk_categories.isin(known_risk_categories)).sum()) if not risk.empty else 0
    if other_risk_categories:
        risk_category_counts["UNCATEGORIZED_OR_OTHER"] = other_risk_categories
    drivers_requiring_investigation = (
        int((risk_categories != "NO_DIRECT_RISK_SIGNAL_FOUND").sum())
        if risk_available and "RiskCategory" in risk.columns
        else 0
    )
    risk_distribution = {
        "available": risk_available,
        "record_count": len(risk) if risk_available else None,
        "categories": [
            {"name": label, "value": risk_category_counts[key]}
            for key, label in RISK_DISTRIBUTION_CATEGORIES
        ] + (
            [{"name": "Uncategorized or other", "value": other_risk_categories}]
            if other_risk_categories else []
        ),
        "note": "Investigation priority is not confirmation of vulnerability. No direct risk signal is not proof of safety.",
    }

    blocklist_status = _series(blocklist, "AnalysisStatus").str.upper()
    blocklist_no_match = int(
        blocklist_status.str.contains("NO_SHA256_MATCH|NO_HASH_MATCH|NO_MATCH_FOUND", regex=True, na=False).sum()
    ) if blocklist_available else 0
    blocklist_missing_hash = int(
        blocklist_status.str.contains("MISSING|INVALID", regex=True, na=False).sum()
    ) if blocklist_available else 0
    blocklist_overview = {
        "available": blocklist_available,
        "drivers_analyzed": len(blocklist) if blocklist_available else None,
        "potential_hash_matches": potential_matches if blocklist_available else None,
        "no_match_records": blocklist_no_match if blocklist_available else None,
        "missing_or_invalid_hashes": blocklist_missing_hash if blocklist_available else None,
        "hash_rules_available": False,
        "hash_rules_count": None,
        "hash_rules_note": "The blocklist analysis CSV does not report the total number of Microsoft hash rules.",
        "interpretation": "No hash match and missing hashes do not establish that a driver is safe.",
    }
    cve_pipeline = _cve_pipeline_overview(source_statuses)
    if cve_pipeline["reconciliation"]["status"] == "discrepancy":
        warnings_for_pipeline = cve_pipeline["reconciliation"]["warnings"]
    else:
        warnings_for_pipeline = []

    # charts
    charts: Dict[str, List[Dict[str, Any]]] = {}
    charts["driver_state"] = _value_counts(drivers, "State") if "State" in drivers.columns else []
    charts["signature_status"] = _value_counts(drivers, "SignatureStatus") if "SignatureStatus" in drivers.columns else []
    charts["blocklist_status"] = _value_counts(blocklist, "AnalysisStatus") if "AnalysisStatus" in blocklist.columns else []
    if not nvd.empty and "Severity" in nvd.columns:
        sev = _series(nvd, "Severity").replace("", "UNKNOWN")
        # unique CVE severity: pick highest per CVE? easier: count records but label clearly; also provide unique chart
        charts["cve_severity_records"] = [{"name": k, "value": int(v)} for k, v in sev.value_counts().items()]
        if "CVE_ID" in nvd.columns:
            # unique by CVE_ID taking the max severity rank
            rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0, "": 0}
            tmp = nvd[["CVE_ID", "Severity"]].copy()
            tmp["CVE_ID"] = _series(tmp, "CVE_ID")
            tmp["Severity"] = _series(tmp, "Severity").str.upper().replace("", "UNKNOWN")
            tmp = tmp[tmp["CVE_ID"] != ""]
            tmp["_r"] = tmp["Severity"].map(rank).fillna(0)
            idx = tmp.groupby("CVE_ID")["_r"].idxmax()
            uniq = tmp.loc[idx, "Severity"].value_counts()
            charts["cve_severity_unique"] = [{"name": k, "value": int(v)} for k, v in uniq.items()]
    else:
        charts["cve_severity_records"] = []
        charts["cve_severity_unique"] = []
    charts["risk_category"] = risk_distribution["categories"] if risk_available else []
    charts["manual_review"] = _value_counts(risk, "HumanReviewRequired") if "HumanReviewRequired" in risk.columns else []

    warnings = store.warnings()
    warnings.extend({
        "level": "warning",
        "code": "CVE_PIPELINE_DISCREPANCY",
        "message": message,
        "context": {},
    } for message in warnings_for_pipeline)
    # apple mismatch warning
    for m in get_evidence_mismatches():
        warnings.append({
            "level": "warning",
            "code": "EVIDENCE_LINK_MISMATCH",
            "message": m["issue"],
            "context": {"driver": m["driver_name"], "sha256": m["driver_sha256"]},
        })

    notes = [
        "Counts are calculated from available CSV records only (no invented values).",
        "NVD evidence, validator-processed CVEs, potential driver matches, and explicitly confirmed driver-level findings are reported separately.",
        "Potential matches are not confirmed vulnerabilities; confirmation requires ConfirmedVulnerable=YES in driver-level evidence.",
        "A missing SHA256/blocklist match does not establish that a driver is safe.",
        "Risk priority is a research prioritisation score, not a verified probability of exploitation.",
    ]
    if not evidence.empty:
        notes.append("Driver-level evidence rows are available and shown on the Evidence page; verify linkage against risk assessment.")

    monitoring_status = dashboard_data_service.status()
    return {
        "kpis": {
            "total_discovered_drivers": total,
            "running_drivers": running,
            "stopped_drivers": stopped,
            "drivers_with_valid_sha256": valid_sha,
            "drivers_with_missing_or_invalid_sha256": missing_sha,
            "drivers_with_missing_files": missing_files,
            "total_unique_cves": unique_cves,
            "total_cve_records": total_cve_records,
            "validated_unique_cves": cve_metrics["validated_unique_cves"],
            "potential_cve_driver_matches": cve_metrics["potential_cve_driver_matches"],
            "confirmed_driver_vulnerabilities": cve_metrics["confirmed_driver_vulnerabilities"],
            "potential_blocklist_matches": potential_matches,
            "drivers_requiring_manual_review": manual_review,
            "drivers_with_incomplete_evidence": incomplete,
            "nvd_candidate_records": nvd_candidate_records,
            "cve_evidence_records": len(store.df("cve_evidence")) if source_by_key.get("cve_evidence", {}).get("available") else 0,
            "driver_level_evidence_records": len(evidence) if source_by_key.get("driver_level", {}).get("available") else 0,
            "drivers_requiring_investigation": drivers_requiring_investigation,
        },
        "charts": charts,
        "metric_availability": {
            "total_discovered_drivers": driver_source_available,
            "drivers_with_valid_sha256": driver_source_available and sha_col is not None,
            "drivers_with_missing_or_invalid_sha256": driver_source_available and sha_col is not None,
            "potential_blocklist_matches": blocklist_available,
            "nvd_candidate_records": nvd_available,
            "cve_evidence_records": bool(source_by_key.get("cve_evidence", {}).get("available")),
            "driver_level_evidence_records": bool(source_by_key.get("driver_level", {}).get("available")),
            "drivers_requiring_investigation": risk_available and "RiskCategory" in risk.columns,
        },
        "risk_distribution": risk_distribution,
        "blocklist_overview": blocklist_overview,
        "cve_pipeline": cve_pipeline,
        "last_refreshed": store.last_refreshed,
        "data_sources": source_statuses,
        "monitoring_run": monitoring_status["dashboard_run"],
        "latest_monitoring_run": monitoring_status["latest_run"],
        "dashboard_data_source": monitoring_status["source"],
        "dashboard_data_message": monitoring_status["message"],
        "warnings": warnings,
        "notes": notes,
    }


def list_drivers(q: str = "", state: str = "", signature: str = "", company: str = "", page: int = 1, page_size: int = 25, sort_by: str = "Name", sort_dir: str = "asc", inventory_records: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    if inventory_records is not None:
        df = pd.DataFrame.from_records(inventory_records)
    else:
        df = store.df("drivers_enriched")
        if df.empty:
            df = store.df("drivers")
    df = _filter_df(df, {"State": state, "SignatureStatus": signature, "CompanyName": company})
    df = _search_df(df, q, ["Name", "DisplayName", "CompanyName", "ProductName", "OriginalFilename", "PathName", "ResolvedPath", "SHA256"])
    return paginate(df, page, page_size, sort_by, sort_dir)


def list_blocklist(q: str = "", status: str = "", company: str = "", page: int = 1, page_size: int = 25, sort_by: str = "Name", sort_dir: str = "asc") -> Dict[str, Any]:
    df = store.df("blocklist")
    df = _filter_df(df, {"AnalysisStatus": status, "CompanyName": company})
    df = _search_df(df, q, ["Name", "DisplayName", "CompanyName", "SHA256", "MatchedRuleID", "MatchedFriendlyName"])
    res = paginate(df, page, page_size, sort_by, sort_dir)
    # summary
    summary = {
        "total_analyzed": len(store.df("blocklist")),
        "potential_matches": 0,
        "no_match": 0,
        "missing_or_invalid_sha256": 0,
    }
    all_df = store.df("blocklist")
    if not all_df.empty and "AnalysisStatus" in all_df.columns:
        s = _series(all_df, "AnalysisStatus").str.upper()
        summary["potential_matches"] = int((s.str.contains("MATCH", na=False) & ~s.str.contains("NO_", na=False) & ~s.str.contains("MISSING", na=False) & ~s.str.contains("INVALID", na=False)).sum())
        summary["no_match"] = int((s.str.contains("NO_SHA256_MATCH_FOUND", na=False)).sum())
        summary["missing_or_invalid_sha256"] = int((s.str.contains("MISSING_OR_INVALID_SHA256", na=False)).sum())
    res["summary"] = summary
    res["charts"] = {"analysis_status": _value_counts(all_df, "AnalysisStatus") if not all_df.empty else []}
    return res


def list_cves(q: str = "", severity: str = "", driver: str = "", validation: str = "", page: int = 1, page_size: int = 25, sort_by: str = "CVSSScore", sort_dir: str = "desc") -> Dict[str, Any]:
    # Prefer applicability/validated merged view if available; fall back to nvd.
    df = store.df("applicability")
    source = "applicability"
    if df.empty:
        df = store.df("validated_cve")
        source = "validated_cve"
    if df.empty:
        df = store.df("nvd")
        source = "nvd"
    df = _filter_df(df, {"Severity": severity, "DriverName": driver, "ValidationStatus": validation})
    df = _search_df(df, q, ["CVE_ID", "DriverName", "DisplayName", "CompanyName", "ProductName", "OriginalFilename", "Description", "ValidationStatus", "ApplicabilityStatus"])
    res = paginate(df, page, page_size, sort_by, sort_dir)
    all_df = store.df("applicability") if not store.df("applicability").empty else (store.df("validated_cve") if not store.df("validated_cve").empty else store.df("nvd"))
    res["summary"] = {
        "total_records": len(all_df),
        "unique_cves": int(_series(all_df, "CVE_ID").replace("", pd.NA).dropna().nunique()) if "CVE_ID" in all_df.columns else 0,
        "unique_drivers": int(_series(all_df, "DriverName").replace("", pd.NA).dropna().nunique()) if "DriverName" in all_df.columns else 0,
        "source": source,
        **_cve_reporting_metrics(store.df("nvd"), store.df("validated_cve"), store.df("driver_level")),
    }
    res["charts"] = {
        "severity": _value_counts(all_df, "Severity") if not all_df.empty else [],
        "validation_status": _value_counts(all_df, "ValidationStatus") if "ValidationStatus" in all_df.columns else [],
        "applicability_status": _value_counts(all_df, "ApplicabilityStatus") if "ApplicabilityStatus" in all_df.columns else [],
    }
    res["notes"] = [
        "Keyword/product matches are not proof of vulnerability. CVE applicability requires manual evidence review.",
        "Total records and unique CVE IDs are reported separately.",
    ]
    return res


def _resolve_risk_row(risk: pd.DataFrame, sha: str, name: str) -> Optional[Dict[str, Any]]:
    if risk.empty:
        return None
    sha_col = _pick_col(risk, "SHA256", "DriverSHA256")
    name_col = _pick_col(risk, "Name", "DriverName")
    matches = pd.DataFrame()
    if sha_col and sha and not is_missing_hash(sha):
        matches = risk[_norm_hash_series(risk, sha_col) == sha]
        if matches.empty and name_col and name:
            same_name = risk[_norm_name_series(risk, name_col) == norm_name(name)]
            matches = same_name[
                _norm_hash_series(same_name, sha_col).map(is_missing_hash)
            ]
    if matches.empty and name_col and name:
        if not (sha_col and sha and not is_missing_hash(sha)):
            matches = risk[_norm_name_series(risk, name_col) == norm_name(name)]
    if matches.empty:
        return None
    return df_records(matches.iloc[[0]])[0]


def _evidence_index() -> Dict[str, List[Dict[str, Any]]]:
    dl = store.df("driver_level")
    idx: Dict[str, List[Dict[str, Any]]] = {}
    if dl.empty:
        return idx
    for r in df_records(dl):
        sha = norm_hash(r.get("DriverSHA256") or r.get("SHA256"))
        name = norm_name(r.get("DriverName") or r.get("Name"))
        if sha and not is_missing_hash(sha):
            idx.setdefault(f"sha:{sha}", []).append(r)
        if name:
            idx.setdefault(f"name:{name}", []).append(r)
    return idx


def _linked_evidence_rows(idx: Dict[str, List[Dict[str, Any]]], sha: str, name: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    seen = set()
    keys = []
    if sha and not is_missing_hash(sha):
        keys.append(f"sha:{sha}")
    elif name:
        keys.append(f"name:{norm_name(name)}")
    for k in keys:
        for r in idx.get(k, []):
            # dedupe by CVE_ID + assessment + referenced files (preserve distinct records)
            sig = (r.get("CVE_ID",""), r.get("DriverLevelAssessment",""), r.get("CVEReferencedDriverFiles",""), r.get("DriverSHA256", r.get("SHA256","")))
            if sig in seen:
                continue
            seen.add(sig)
            rows.append(r)
    if sha and not is_missing_hash(sha) and name:
        for r in idx.get(f"name:{norm_name(name)}", []):
            evidence_sha = norm_hash(r.get("DriverSHA256") or r.get("SHA256"))
            if evidence_sha and not is_missing_hash(evidence_sha):
                continue
            sig = (r.get("CVE_ID",""), r.get("DriverLevelAssessment",""), r.get("CVEReferencedDriverFiles",""), r.get("DriverSHA256", r.get("SHA256","")))
            if sig in seen:
                continue
            seen.add(sig)
            rows.append(r)
    return rows


def _overlay_risk_with_evidence(risk_row: Optional[Dict[str, Any]], evidence_rows: List[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Return (risk_row_for_display, meta). Does not modify source CSVs.

    If risk CSV is missing linked driver-level evidence, overlay evidence-derived
    fields for API/display so the dashboard does not report NO_CVE_RECORD when
    evidence exists. Original risk values are preserved under meta.
    """
    meta = {"evidence_overlay_applied": False, "original_risk_cve_ids": "", "original_risk_assessment": ""}
    if not risk_row:
        return risk_row, meta
    out = dict(risk_row)
    meta["original_risk_cve_ids"] = (risk_row.get("CVEIDs") or "").strip()
    meta["original_risk_assessment"] = (risk_row.get("DriverLevelCVEAssessment") or "").strip()
    if not evidence_rows:
        return out, meta

    risk_cves = {c.strip() for c in (out.get("CVEIDs") or "").replace(";", ",").split(",") if c.strip()}
    dl_cves = [((r.get("CVE_ID") or "").strip()) for r in evidence_rows if (r.get("CVE_ID") or "").strip()]
    dl_unique = sorted(set(dl_cves))
    missing = [c for c in dl_unique if c not in risk_cves]
    risk_assess = (out.get("DriverLevelCVEAssessment") or "").strip().upper()
    # Overlay only when risk CSV is missing evidence or clearly lost linkage.
    needs_overlay = bool(missing) or (risk_assess in {"", "NO_CVE_RECORD", "UNKNOWN"} and len(dl_unique) > 0) or (safe_int(out.get("CVERecordsFound"), 0) == 0 and len(dl_unique) > 0)
    if not needs_overlay:
        return out, meta

    # Merge CVE IDs (preserve any existing + add missing) and dedupe.
    merged = sorted(set([c for c in risk_cves if c] + dl_unique))
    assessments = [(r.get("DriverLevelAssessment") or "").strip() for r in evidence_rows if (r.get("DriverLevelAssessment") or "").strip()]
    # overall assessment (conservative)
    if "SAME_COMPONENT_POTENTIAL_RELEVANCE_REQUIRES_REVIEW" in assessments:
        overall = "SAME_DRIVER_COMPONENT_SIGNAL_REQUIRES_REVIEW"
    elif "PRODUCT_LEVEL_MATCH_DRIVER_IMPACT_UNCONFIRMED" in assessments:
        overall = "PRODUCT_LEVEL_CVE_SIGNAL_REQUIRES_REVIEW"
    elif "NVD_EVIDENCE_UNAVAILABLE" in assessments:
        overall = "CVE_EVIDENCE_INCOMPLETE"
    elif "DIFFERENT_COMPONENT_REQUIRES_MANUAL_REVIEW" in assessments:
        overall = "DIFFERENT_COMPONENT_CVE_EVIDENCE"
    else:
        overall = "CVE_EVIDENCE_REQUIRES_REVIEW"

    notes = []
    for r in evidence_rows:
        note = (r.get("DriverLevelEvidenceNote") or "").strip()
        cve = (r.get("CVE_ID") or "").strip()
        if note:
            notes.append(f"{cve}: {note}" if cve else note)
    # unique notes preserve order
    seen = set(); uniq_notes = []
    for n in notes:
        if n in seen: continue
        seen.add(n); uniq_notes.append(n)

    out["CVEIDs"] = " ; ".join(merged)
    out["UniqueCVECount"] = str(len(merged))
    out["CVERecordsFound"] = str(len(evidence_rows))
    out["DriverLevelCVEAssessment"] = overall
    out["CVEEvidenceSummary"] = " | ".join(uniq_notes)[:1000]
    out["HumanReviewRequired"] = "YES"
    # never escalate to confirmed vulnerable based on this overlay
    if str(out.get("ConfirmedVulnerable", "")).upper() != "YES":
        out["ConfirmedVulnerable"] = "NO"
    out["EvidenceLinkStatus"] = "LINKED_FROM_DRIVER_LEVEL_EVIDENCE_READ_ONLY"
    out["EvidenceLinkNote"] = "CVE evidence linked by SHA256/name from driver_level_results for display. Original risk CSV was not modified; regenerate risk assessment to persist."
    meta["evidence_overlay_applied"] = True
    return out, meta


def get_evidence_mismatches() -> List[Dict[str, Any]]:
    """Detect linkage issues between driver-level evidence and risk rows.

    Also surfaces evidence that exists in driver_level_results but is missing from the
    risk CSV (read-only; original CSVs are never modified).
    """
    dl = store.df("driver_level")
    risk = store.df("risk")
    mismatches: List[Dict[str, Any]] = []
    if dl.empty or risk.empty:
        return mismatches

    # group driver_level by preferred key (SHA256) with name fallback
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for r in df_records(dl):
        sha = norm_hash(r.get("DriverSHA256") or r.get("SHA256"))
        name = (r.get("DriverName") or r.get("Name") or "").strip()
        key = f"sha:{sha}" if sha and not is_missing_hash(sha) else f"name:{norm_name(name)}"
        groups.setdefault(key, []).append(r)

    for _, rows in groups.items():
        sample = rows[0]
        sha = norm_hash(sample.get("DriverSHA256") or sample.get("SHA256"))
        name = (sample.get("DriverName") or sample.get("Name") or "").strip()
        dl_cves = sorted({(r.get("CVE_ID") or "").strip() for r in rows if (r.get("CVE_ID") or "").strip()})
        risk_row = _resolve_risk_row(risk, sha, name)

        if risk_row is None:
            risk_name_col = _pick_col(risk, "Name", "DriverName")
            risk_hash_col = _pick_col(risk, "SHA256", "DriverSHA256")
            same_name_risk = (
                risk[_norm_name_series(risk, risk_name_col) == norm_name(name)]
                if risk_name_col and name
                else pd.DataFrame()
            )
            other_hashes = sorted({
                value
                for value in _norm_hash_series(same_name_risk, risk_hash_col)
                if value and not is_missing_hash(value)
            }) if risk_hash_col else []
            hash_mismatch = bool(sha and not is_missing_hash(sha) and other_hashes)
            issue = (
                f"{name}: same-name risk row(s) have a different SHA256 ({', '.join(other_hashes)}); "
                "they were not linked to the driver-level evidence."
                if hash_mismatch
                else f"{name}: driver-level evidence exists but no matching risk-assessment row was found by SHA256/name."
            )
            mismatches.append({
                "driver_name": name,
                "driver_sha256": sha,
                "issue": issue,
                "driver_level_cve_ids": dl_cves,
                "risk_cve_ids": [],
                "risk_sha256_values": other_hashes,
                "driver_level_records_found": len(rows),
                "risk_cve_records_found": 0,
                "risk_assessment": "SHA256_MISMATCH" if hash_mismatch else "MISSING_RISK_ROW",
                "details": [{"cve_id": r.get("CVE_ID", ""), "assessment": r.get("DriverLevelAssessment", ""), "referenced_driver_files": r.get("CVEReferencedDriverFiles", ""), "note": r.get("DriverLevelEvidenceNote", ""), "product_version_assessment": r.get("ProductVersionAssessment", ""), "confirmed_vulnerable": r.get("ConfirmedVulnerable", ""), "human_review_required": r.get("HumanReviewRequired", "")} for r in rows],
            })
            continue

        risk_cve_raw = (risk_row.get("CVEIDs") or "").strip()
        risk_cves = sorted({c.strip() for c in risk_cve_raw.replace(";", ",").split(",") if c.strip()})
        risk_count = safe_int(risk_row.get("CVERecordsFound"), 0)
        risk_assess = (risk_row.get("DriverLevelCVEAssessment") or "").strip()

        missing_from_risk = [c for c in dl_cves if c not in set(risk_cves)]
        risk_assess_upper = risk_assess.upper()
        # Flag only genuine linkage loss/mismatch; not when risk CSV already reflects the evidence.
        is_mismatch = bool(missing_from_risk) or (risk_count == 0 and len(dl_cves) > 0) or (risk_assess_upper in {"NO_CVE_RECORD", "", "UNKNOWN"} and len(dl_cves) > 0)
        if dl_cves and is_mismatch:
            mismatches.append({
                "driver_name": name,
                "driver_sha256": sha,
                "issue": (
                    f"{name}: driver-level evidence ({len(rows)} record(s), CVEs: {', '.join(dl_cves) or 'none'}) is not fully reflected in the risk CSV "
                    f"(CVERecordsFound={risk_count}, CVEIDs='{risk_cve_raw or 'empty'}', assessment='{risk_assess or 'empty'}'). "
                    f"The dashboard links this evidence by SHA256/name for display (read-only). Original risk CSV was not modified."
                ),
                "driver_level_cve_ids": dl_cves,
                "risk_cve_ids": risk_cves,
                "driver_level_records_found": len(rows),
                "risk_cve_records_found": risk_count,
                "risk_assessment": risk_assess,
                "details": [{"cve_id": r.get("CVE_ID", ""), "assessment": r.get("DriverLevelAssessment", ""), "referenced_driver_files": r.get("CVEReferencedDriverFiles", ""), "note": r.get("DriverLevelEvidenceNote", ""), "product_version_assessment": r.get("ProductVersionAssessment", ""), "confirmed_vulnerable": r.get("ConfirmedVulnerable", ""), "human_review_required": r.get("HumanReviewRequired", "")} for r in rows],
            })
    return mismatches


def list_evidence(
    q: str = "",
    assessment: str = "",
    validation: str = "",
    confirmed: str = "",
    page: int = 1,
    page_size: int = 25,
    sort_by: str = "DriverName",
    sort_dir: str = "asc",
) -> Dict[str, Any]:
    df = store.df("driver_level")
    df = _filter_df(df, {
        "DriverLevelAssessment": assessment,
        "ValidationStatus": validation,
        "ConfirmedVulnerable": confirmed,
    })
    df = _search_df(df, q, ["DriverName", "DriverSHA256", "SHA256", "CVE_ID", "OriginalFilename", "DriverLevelAssessment", "CVEReferencedDriverFiles", "DriverComponentEvidence", "ProductVersionEvidence", "DriverLevelEvidenceNote"])
    res = paginate(df, page, page_size, sort_by, sort_dir)
    res["mismatches"] = get_evidence_mismatches()
    res["notes"] = [
        "Product-level CVE evidence must not be presented as a confirmed driver vulnerability.",
        "Confirmed vulnerability is shown only when explicitly supported by the source evidence.",
        "Driver file version and product version must not be compared as equivalent unless evidence supports it.",
    ]
    return res


def list_risk(
    q: str = "",
    category: str = "",
    company: str = "",
    signature: str = "",
    review: str = "",
    page: int = 1,
    page_size: int = 25,
    sort_by: str = "RiskPriorityScore",
    sort_dir: str = "desc",
    include_evidence_overlay: bool = True,
) -> Dict[str, Any]:
    df = store.df("risk")
    # Read-only overlay: if driver-level evidence exists but risk CSV lacks it, show linked evidence.
    ev_idx = _evidence_index() if include_evidence_overlay else {}
    if not df.empty and ev_idx:
        rows = df_records(df)
        overlaid = []
        for r in rows:
            sha = norm_hash(r.get("SHA256") or r.get("DriverSHA256"))
            name = (r.get("Name") or r.get("DriverName") or "").strip()
            linked = _linked_evidence_rows(ev_idx, sha, name)
            merged, _meta = _overlay_risk_with_evidence(r, linked)
            overlaid.append(merged or r)
        df = pd.DataFrame(overlaid)
    filters = {"RiskCategory": category, "CompanyName": company, "SignatureAssessment": signature}
    if review:
        filters["HumanReviewRequired"] = review
    df = _filter_df(df, filters)
    df = _search_df(df, q, ["Name", "DisplayName", "CompanyName", "ProductName", "OriginalFilename", "SHA256", "RiskCategory", "DriverLevelCVEAssessment", "CVEIDs"])
    res = paginate(df, page, page_size, sort_by, sort_dir)
    all_df = store.df("risk")
    if not all_df.empty and ev_idx:
        rows = df_records(all_df)
        overlaid = []
        for r in rows:
            sha = norm_hash(r.get("SHA256") or r.get("DriverSHA256"))
            name = (r.get("Name") or r.get("DriverName") or "").strip()
            linked = _linked_evidence_rows(ev_idx, sha, name)
            merged, _meta = _overlay_risk_with_evidence(r, linked)
            overlaid.append(merged or r)
        all_df = pd.DataFrame(overlaid)
    res["charts"] = {
        "risk_category": _value_counts(all_df, "RiskCategory") if not all_df.empty else [],
        "signature_assessment": _value_counts(all_df, "SignatureAssessment") if not all_df.empty else [],
        "manual_review": _value_counts(all_df, "HumanReviewRequired") if not all_df.empty else [],
        "top_companies": _value_counts(all_df, "CompanyName")[:10] if not all_df.empty else [],
    }
    res["notes"] = [
        "RiskPriorityScore is a research prioritisation score, not a verified probability of exploitation.",
        "Rows show evidence behind the score; manual review remains required.",
        "Where driver-level evidence exists but the source risk CSV lacks linkage, the API links evidence by SHA256/name for display only (original CSVs unchanged).",
    ]
    res["mismatches"] = get_evidence_mismatches()
    return res


def get_driver(driver_id: str) -> Optional[Dict[str, Any]]:
    # driver_id is expected as sha256 (preferred) or name (fallback)
    needle = (driver_id or "").strip()
    if not needle:
        return None
    needle_hash = norm_hash(needle)
    needle_name = norm_name(needle)

    enriched = store.df("drivers_enriched")
    base = enriched if not enriched.empty else store.df("drivers")
    row: Optional[Dict[str, Any]] = None
    match_basis = "none"

    # prefer enriched by SHA256
    if not base.empty:
        hash_col = "SHA256" if "SHA256" in base.columns else ("DriverSHA256" if "DriverSHA256" in base.columns else "")
        name_col = "Name" if "Name" in base.columns else ("DriverName" if "DriverName" in base.columns else "")
        if hash_col:
            m = base[_norm_hash_series(base, hash_col) == needle_hash]
            if len(m) > 0:
                row = df_records(m.iloc[[0]])[0]
                match_basis = "sha256"
        if row is None and name_col:
            m = base[_norm_name_series(base, name_col) == needle_name]
            if len(m) > 0:
                row = df_records(m.iloc[[0]])[0]
                match_basis = "name"
    if row is None:
        return None

    sha = norm_hash(row.get("SHA256") or row.get("DriverSHA256"))
    name = norm_name(row.get("Name") or row.get("DriverName"))

    linkage_warnings: List[Tuple[str, str]] = []

    def pick(
        df: pd.DataFrame,
        hash_col: str,
        name_col: str,
        source: str,
    ) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
        if df.empty:
            return None, []
        matches = pd.DataFrame()
        has_sha = bool(sha and not is_missing_hash(sha))
        if hash_col in df.columns and has_sha:
            matches = df[_norm_hash_series(df, hash_col) == sha]
            if matches.empty and name_col in df.columns and name:
                same_name = df[_norm_name_series(df, name_col) == name]
                same_name_hashes = _norm_hash_series(same_name, hash_col)
                has_other_hash = same_name_hashes.map(
                    lambda value: bool(value) and not is_missing_hash(value)
                )
                if has_other_hash.any():
                    hashes = sorted(set(same_name_hashes[has_other_hash]))
                    linkage_warnings.append((
                        "EVIDENCE_LINK_SHA256_MISMATCH",
                        f"{source} contains same-name records with a different SHA256 "
                        f"({', '.join(hashes)}); they were not linked to {sha}.",
                    )
                    )
                matches = same_name[~has_other_hash]
                if not matches.empty:
                    linkage_warnings.append((
                        "EVIDENCE_LINK_SHA256_UNAVAILABLE",
                        f"{source} has a same-name record without a usable SHA256; it was linked by name only.",
                    )
                    )
        elif name_col in df.columns and name:
            matches = df[_norm_name_series(df, name_col) == name]
            if has_sha and hash_col not in df.columns and not matches.empty:
                linkage_warnings.append((
                    "EVIDENCE_LINK_SHA256_UNAVAILABLE",
                    f"{source} has no SHA256 column; its same-name record could not be verified by hash.",
                )
                )
        recs = df_records(matches)
        return (recs[0] if recs else None), recs

    bl_one, _ = pick(store.df("blocklist"), "SHA256", "Name", "blocklist_results.csv")
    risk_one, _ = pick(store.df("risk"), "SHA256", "Name", "driver_risk_assessment.csv")
    _, cve_rows = pick(store.df("nvd"), "DriverSHA256", "DriverName", "nvd_results.csv")
    _, cve_evidence_rows = pick(store.df("cve_evidence"), "DriverSHA256", "DriverName", "cve_evidence_results.csv")
    _, ev_rows = pick(store.df("driver_level"), "DriverSHA256", "DriverName", "driver_level_results.csv")
    # also include candidate/evidence-stage rows if present
    _, validated_rows = pick(store.df("validated_cve"), "DriverSHA256", "DriverName", "validated_cve_results.csv")
    _, applicability_rows = pick(store.df("applicability"), "DriverSHA256", "DriverName", "applicability_results.csv")
    _, candidate_review_rows = pick(store.df("non_driver"), "DriverSHA256", "DriverName", "candidate_review.csv")
    _, excluded_candidate_rows = pick(store.df("excluded_candidates"), "DriverSHA256", "DriverName", "excluded_keyword_noise.csv")

    # Read-only display overlay: if risk CSV lost evidence linkage, show linked evidence explicitly.
    risk_display, meta = _overlay_risk_with_evidence(risk_one, ev_rows)

    warnings = []
    if match_basis == "name":
        warnings.append({"level": "info", "code": "NAME_MATCH_FALLBACK", "message": "Driver matched by name fallback (SHA256 not used). Verify identity.", "context": {"name": row.get("Name", "")}})
    if not sha or is_missing_hash(sha):
        warnings.append({"level": "warning", "code": "MISSING_SHA256", "message": "Driver SHA256 is missing/invalid; identity linkage is less certain.", "context": {}})
    for code, warning in linkage_warnings:
        warnings.append({
            "level": "warning",
            "code": code,
            "message": warning,
            "context": {"driver": row.get("Name", ""), "sha256": sha},
        })
    if meta.get("evidence_overlay_applied"):
        warnings.append({
            "level": "warning",
            "code": "RISK_EVIDENCE_LINK_OVERLAY",
            "message": "Driver-level CVE evidence exists but the risk-assessment CSV does not reflect it (join-key mismatch in source risk output). Evidence is linked by SHA256/name for display only; original CSVs were not modified.",
            "context": {"risk_csv_cve_ids": meta.get("original_risk_cve_ids", ""), "risk_csv_assessment": meta.get("original_risk_assessment", "")},
        })

    return {
        "driver": row,
        "blocklist": bl_one,
        "risk": risk_display,
        "cve_records": cve_rows,
        "validated_cve_records": validated_rows,
        "applicability_records": applicability_rows,
        "candidate_review_records": candidate_review_rows,
        "excluded_candidate_records": excluded_candidate_rows,
        "cve_evidence_records": cve_evidence_rows,
        "evidence_records": ev_rows,
        "match_basis": match_basis,
        "warnings": warnings,
    }
