from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import pandas as pd

from app.services.analytics import get_driver, get_evidence_mismatches, overview
from app.services.comparison_service import ComparisonService
from app.services.dashboard_data_service import dashboard_data_service
from app.services.data_loader import is_missing_hash, norm_hash, store
from monitoring.config import MonitorConfig


REPORTS: Dict[str, Dict[str, Any]] = {
    "executive_summary": {
        "title": "Executive Summary",
        "sources": (
            "drivers_enriched",
            "blocklist",
            "nvd",
            "validated_cve",
            "applicability",
            "non_driver",
            "excluded_candidates",
            "applicability_summary",
            "duplicate_driver_cve_records",
            "cve_evidence",
            "driver_level",
            "risk",
        ),
    },
    "driver_inventory": {"title": "Driver Inventory Report", "sources": ("drivers_enriched",)},
    "microsoft_blocklist": {"title": "Microsoft Blocklist Analysis", "sources": ("blocklist",)},
    "nvd_cve_analysis": {
        "title": "NVD CVE Analysis",
        "sources": (
            "nvd",
            "validated_cve",
            "applicability",
            "non_driver",
            "excluded_candidates",
            "applicability_summary",
            "duplicate_driver_cve_records",
            "cve_evidence",
            "driver_level",
        ),
    },
    "driver_level_evidence": {"title": "Driver-Level Evidence Report", "sources": ("cve_evidence", "driver_level")},
    "risk_assessment": {"title": "Risk Assessment Report", "sources": ("risk", "driver_level")},
    "monitoring_history": {"title": "Monitoring and Scan History", "sources": ()},
    "alerts_notifications": {"title": "Alerts and Notifications Report", "sources": ()},
    "driver_investigation": {
        "title": "Individual Driver Investigation Report",
        "sources": (
            "drivers_enriched",
            "blocklist",
            "nvd",
            "validated_cve",
            "applicability",
            "non_driver",
            "excluded_candidates",
            "cve_evidence",
            "driver_level",
            "risk",
        ),
    },
}

SOURCE_FILENAMES = {
    "drivers": "drivers_enriched.csv",
    "drivers_enriched": "drivers_enriched.csv",
    "blocklist": "blocklist_results.csv",
    "nvd": "nvd_results.csv",
    "validated_cve": "validated_cve_results.csv",
    "applicability": "applicability_results.csv",
    "non_driver": "candidate_review.csv",
    "excluded_candidates": "excluded_keyword_noise.csv",
    "applicability_summary": "applicability_summary.csv",
    "duplicate_driver_cve_records": "duplicate_driver_cve_records.csv",
    "cve_evidence": "cve_evidence_results.csv",
    "driver_level": "driver_level_results.csv",
    "risk": "driver_risk_assessment.csv",
}

STATUS_FIELDS = (
    "AnalysisStatus",
    "ValidationStatus",
    "ApplicabilityStatus",
    "CandidateReviewStatus",
    "EvidenceAssessment",
    "DriverLevelAssessment",
    "RiskCategory",
    "RiskPriorityScore",
)

STATUS_FIELDS_BY_SOURCE = {
    "nvd": ("AnalysisStatus",),
    "validated_cve": ("ValidationStatus", "AnalysisStatus"),
    "applicability": ("ApplicabilityStatus", "ValidationStatus", "AnalysisStatus"),
    "non_driver": ("CandidateReviewStatus", "ApplicabilityStatus", "ValidationStatus"),
    "excluded_candidates": ("CandidateReviewStatus", "ApplicabilityStatus", "ValidationStatus"),
    "cve_evidence": ("EvidenceAssessment", "CandidateReviewStatus"),
    "driver_level": ("DriverLevelAssessment", "EvidenceAssessment"),
}

METRIC_SOURCES = {
    "total_discovered_drivers": ("drivers_enriched", "drivers"),
    "running_drivers": ("drivers_enriched", "drivers"),
    "stopped_drivers": ("drivers_enriched", "drivers"),
    "drivers_with_valid_sha256": ("drivers_enriched", "drivers"),
    "drivers_with_missing_or_invalid_sha256": ("drivers_enriched", "drivers"),
    "drivers_with_missing_files": ("drivers_enriched", "drivers"),
    "total_unique_cves": ("nvd",),
    "total_cve_records": ("nvd",),
    "validated_unique_cves": ("validated_cve",),
    "potential_cve_driver_matches": ("validated_cve",),
    "confirmed_driver_vulnerabilities": ("driver_level",),
    "potential_blocklist_matches": ("blocklist",),
    "drivers_requiring_manual_review": ("risk",),
    "drivers_with_incomplete_evidence": ("risk",),
}

REPORT_METRICS = {
    "executive_summary": tuple(METRIC_SOURCES),
    "driver_inventory": (
        "total_discovered_drivers",
        "running_drivers",
        "stopped_drivers",
        "drivers_with_valid_sha256",
        "drivers_with_missing_or_invalid_sha256",
        "drivers_with_missing_files",
    ),
    "microsoft_blocklist": ("potential_blocklist_matches",),
    "nvd_cve_analysis": (
        "total_unique_cves",
        "total_cve_records",
        "validated_unique_cves",
        "potential_cve_driver_matches",
        "confirmed_driver_vulnerabilities",
    ),
    "driver_level_evidence": ("confirmed_driver_vulnerabilities",),
    "risk_assessment": ("drivers_requiring_manual_review", "drivers_with_incomplete_evidence"),
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _first(row: Dict[str, Any], fields: Iterable[str]) -> str:
    return next((_text(row.get(field)) for field in fields if _text(row.get(field))), "")


def _trace_record(record: Dict[str, Any], source: str, filename: str) -> Dict[str, Any]:
    name = _first(record, ("Name", "DriverName", "DisplayName"))
    sha256 = norm_hash(_first(record, ("SHA256", "DriverSHA256")))
    cve_id = _first(record, ("CVE_ID", "CVEID", "CVE")).upper()
    status = _first(record, STATUS_FIELDS_BY_SOURCE.get(source, STATUS_FIELDS))
    limitations: List[str] = []
    if not sha256 or is_missing_hash(sha256):
        limitations.append("SHA256 is unavailable; hash-based linkage cannot be verified.")
    if "NO_SHA256_MATCH" in status.upper() or "NO_HASH_MATCH" in status.upper():
        limitations.append("No SHA256 blocklist match is recorded; this is not evidence that the driver is safe.")
    if any(token in status.upper() for token in ("INCOMPLETE", "UNAVAILABLE", "UNKNOWN")):
        limitations.append("The source assessment is incomplete or unavailable; missing evidence is not a zero finding.")
    if "EXCLUDED" in status.upper():
        limitations.append(
            "This record was excluded from candidate evidence retrieval because identity evidence was not confirmed; exclusion does not prove no vulnerability."
        )
    if any(token in status.upper() for token in ("PRODUCT_LEVEL", "POTENTIAL", "REQUIRES_REVIEW")):
        limitations.append("This is a potential or product-level signal and requires driver-specific analyst review.")
    if _text(record.get("ConfirmedVulnerable")).upper() != "YES":
        limitations.append("This row does not mark the driver as confirmed vulnerable.")
    if source == "monitoring_runs":
        limitations = []
    return {
        "source_file": filename,
        "source": source,
        "driver_identifier": sha256 or name or "unavailable",
        "driver_name": name or None,
        "sha256": sha256 or None,
        "cve_id": cve_id or None,
        "assessment_status": status or "not stated",
        "evidence_limitation": limitations,
        "human_review_required": True,
        "record": record,
    }


def _source_state(source: str) -> Dict[str, Any]:
    state = store.get(source)
    return {
        "source": source,
        "filename": SOURCE_FILENAMES.get(source, state.path.name),
        "available": state.available,
        "row_count": state.row_count,
        "last_modified": state.last_modified,
        "error": state.error,
    }


def _source_evidence(source: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    state = _source_state(source)
    if not state["available"]:
        return state, []
    frame: pd.DataFrame = store.df(source)
    records = [
        _trace_record(row, source, state["filename"])
        for row in frame.fillna("").to_dict(orient="records")
    ]
    return state, records


def _manifest_records(config: MonitorConfig) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[str]]:
    source = {
        "source": "monitoring_runs",
        "filename": "monitoring/runs/*/manifest.json",
        "available": config.runs_dir.is_dir(),
        "row_count": 0,
        "last_modified": None,
        "error": None,
    }
    warnings: List[str] = []
    records: List[Dict[str, Any]] = []
    if not config.runs_dir.is_dir():
        source["error"] = "Monitoring run directory is unavailable."
        return source, records, warnings

    manifests = sorted(config.runs_dir.glob("*/manifest.json"), key=lambda path: path.parent.name, reverse=True)
    for path in manifests:
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            warnings.append(f"Could not read {path.parent.name}/manifest.json ({exc.__class__.__name__}).")
            records.append(_trace_record(
                {"RunID": path.parent.name, "Status": "INVALID_MANIFEST", "Error": exc.__class__.__name__},
                "monitoring_runs",
                "manifest.json",
            ))
            continue
        if not isinstance(manifest, dict) or manifest.get("run_id") != path.parent.name:
            warnings.append(f"Monitoring manifest identity is invalid for run directory {path.parent.name}.")
            records.append(_trace_record(
                {"RunID": path.parent.name, "Status": "INVALID_MANIFEST"},
                "monitoring_runs",
                "manifest.json",
            ))
            continue

        status = _text(manifest.get("status")).lower() or "unknown"
        row = {
            "RunID": manifest.get("run_id"),
            "Status": status,
            "StartedAt": manifest.get("started_at"),
            "EndedAt": manifest.get("ended_at"),
            "Platform": manifest.get("platform"),
            "Summary": manifest.get("summary", {}),
            "Stages": [
                {"name": stage.get("name"), "status": stage.get("status")}
                for stage in manifest.get("stages", [])
                if isinstance(stage, dict)
            ] if isinstance(manifest.get("stages"), list) else [],
            "OutputIncluded": status in {"success", "completed"},
        }
        traced = _trace_record(row, "monitoring_runs", "manifest.json")
        traced["driver_identifier"] = str(row["RunID"])
        traced["assessment_status"] = status
        if status not in {"success", "completed"}:
            traced["evidence_limitation"].append(
                "This monitoring attempt is incomplete or unsuccessful; its output is excluded from analysis reports."
            )
            warnings.append(f"Run {path.parent.name} has status '{status}'; its outputs are not presented as complete.")
        records.append(traced)

    source["row_count"] = len(records)
    return source, records, warnings


def _alert_records(config: MonitorConfig) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[str]]:
    path = config.state_dir / "alerts.json"
    source = {
        "source": "alerts",
        "filename": "alerts.json",
        "available": path.is_file(),
        "row_count": 0,
        "last_modified": None,
        "error": None,
    }
    warnings: List[str] = []
    if not path.is_file():
        source["error"] = "Persisted alert store is unavailable."
        warnings.append("No persisted alert records are available; no alerts were inferred from run or comparison data.")
        return source, [], warnings

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        source["error"] = f"Could not read alert records ({exc.__class__.__name__})."
        warnings.append(source["error"])
        return source, [], warnings
    items = data.get("items", []) if isinstance(data, dict) else data
    if not isinstance(items, list):
        source["error"] = "Persisted alert store has an invalid record shape."
        warnings.append(source["error"])
        return source, [], warnings
    records = [
        _trace_record(
            {
                **item,
                "Name": item.get("driver_name") or item.get("driver") or "",
                "SHA256": item.get("driver_sha256") or item.get("sha256") or "",
                "CVE_ID": item.get("cve_id") or "",
                "AnalysisStatus": item.get("status") or item.get("category") or "",
            },
            "alerts",
            "alerts.json",
        )
        for item in items
        if isinstance(item, dict)
    ]
    source["row_count"] = len(records)
    try:
        source["last_modified"] = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
    except OSError as exc:
        source["error"] = f"Could not inspect alert store timestamp ({exc.__class__.__name__})."
        warnings.append(source["error"])
    return source, records, warnings


def _comparison_snapshot(config: MonitorConfig) -> Dict[str, Any]:
    comparison = ComparisonService(config=config).latest_comparison()
    return {
        key: comparison.get(key)
        for key in (
            "found",
            "status",
            "base_run_id",
            "target_run_id",
            "summary",
            "domains",
            "incomplete_reasons",
            "message",
        )
        if key in comparison
    }


def _relevant_mismatches(driver_identifier: Optional[str]) -> List[Dict[str, Any]]:
    mismatches = get_evidence_mismatches()
    if not driver_identifier:
        return mismatches
    target_hash = norm_hash(driver_identifier)
    target_name = driver_identifier.strip().lower()
    return [
        item
        for item in mismatches
        if (target_hash and norm_hash(item.get("driver_sha256")) == target_hash)
        or (target_name and _text(item.get("driver_name")).lower() == target_name)
    ]


def _report_summary(report_type: str, evidence: List[Dict[str, Any]]) -> Dict[str, Any]:
    kpis = overview().get("kpis", {})
    summary = {
        metric: kpis.get(metric)
        for metric in REPORT_METRICS.get(report_type, ())
    }
    for metric in tuple(summary):
        if not any(store.get(key).available for key in METRIC_SOURCES[metric]):
            summary[metric] = None
    summary["report_evidence_records"] = sum(
        len(dataset.get("records", [])) for dataset in evidence
    )
    return summary


def build_report(report_type: str, driver_identifier: Optional[str] = None) -> Dict[str, Any]:
    definition = REPORTS.get(report_type)
    if definition is None:
        raise ValueError("Unknown report type.")
    if report_type == "driver_investigation" and not driver_identifier:
        raise ValueError("A driver name or SHA256 is required for an individual investigation report.")

    now = _utc_now()
    monitor_config = MonitorConfig.from_env()
    dashboard = dashboard_data_service.status()
    evidence: List[Dict[str, Any]] = []
    data_sources: List[Dict[str, Any]] = []
    warnings: List[str] = []
    report_scope: Dict[str, Any] = {
        "dashboard_source": dashboard.get("source"),
        "selected_complete_run": dashboard.get("dashboard_run"),
        "latest_run_attempt": dashboard.get("latest_run"),
    }
    limitations = [
        "Research evidence is informational and is not a security certification or live system scan.",
        "Absence of a CVE or blocklist match does not establish that a driver is safe.",
        "Product-level and filename matches are not proof that a specific driver file is vulnerable.",
        "Analyst review is required for vulnerability, applicability, and risk decisions.",
    ]

    if report_type == "driver_investigation":
        bundle = get_driver(driver_identifier or "")
        if not bundle:
            raise LookupError("Driver was not found in the selected evidence snapshot.")
        selected = {
            "drivers_enriched": [bundle["driver"]] if bundle.get("driver") else [],
            "blocklist": [bundle["blocklist"]] if bundle.get("blocklist") else [],
            "nvd": bundle.get("cve_records", []),
            "validated_cve": bundle.get("validated_cve_records", []),
            "applicability": bundle.get("applicability_records", []),
            "non_driver": bundle.get("candidate_review_records", []),
            "excluded_candidates": bundle.get("excluded_candidate_records", []),
            "cve_evidence": bundle.get("cve_evidence_records", []),
            "driver_level": bundle.get("evidence_records", []),
            "risk": [bundle["risk"]] if bundle.get("risk") else [],
        }
        for source in definition["sources"]:
            state = _source_state(source)
            data_sources.append(state)
            if state["available"]:
                evidence.append({
                    **state,
                    "records": [
                        _trace_record(row, source, state["filename"])
                        for row in selected.get(source, [])
                    ],
                })
                if not selected.get(source):
                    warnings.append(
                        f"{state['filename']} is available, but no records were linked to the selected driver."
                    )
            else:
                warnings.append(f"{state['filename']} is unavailable ({state['error'] or 'missing source'}).")
        warnings.extend(item["message"] for item in bundle.get("warnings", []))
    elif report_type == "monitoring_history":
        state, rows, source_warnings = _manifest_records(monitor_config)
        data_sources.append(state)
        evidence.append({**state, "records": rows})
        warnings.extend(source_warnings)
        comparison = _comparison_snapshot(monitor_config)
        if comparison.get("status") == "not_enough_runs":
            warnings.append("No comparable pair of successful complete runs is available; scan differences are unavailable.")
        report_scope = {
            "dashboard_source": dashboard.get("source"),
            "selected_complete_run": dashboard.get("dashboard_run"),
            "latest_run_attempt": dashboard.get("latest_run"),
            "latest_comparison": comparison,
        }
    elif report_type == "alerts_notifications":
        state, rows, source_warnings = _alert_records(monitor_config)
        data_sources.append(state)
        evidence.append({**state, "records": rows})
        warnings.extend(source_warnings)
        comparison = _comparison_snapshot(monitor_config)
        if comparison.get("status") == "not_enough_runs":
            warnings.append("The comparison service has no valid comparable run pair; no changes or alerts are inferred.")
        report_scope = {
            "latest_comparison": comparison,
            "alert_records_are_persisted_only": True,
        }
    else:
        for source in definition["sources"]:
            state, rows = _source_evidence(source)
            data_sources.append(state)
            evidence.append({**state, "records": rows})
            if not state["available"]:
                warnings.append(f"{state['filename']} is unavailable ({state['error'] or 'missing source'}).")
            elif state["row_count"] == 0:
                warnings.append(f"{state['filename']} is available but empty.")

    mismatches = _relevant_mismatches(driver_identifier if report_type == "driver_investigation" else None)
    if mismatches:
        warnings.append(f"{len(mismatches)} source linkage discrepancy record(s) were detected; source rows remain separate.")
        limitations.append("Discrepant CSV findings are shown independently; values are not silently merged.")
    for item in warnings:
        if item not in limitations and "incomplete" in item.lower():
            limitations.append(item)

    if dashboard.get("message"):
        warnings.append(str(dashboard["message"]))

    summary = _report_summary(report_type, evidence)
    if report_type == "executive_summary":
        for source in data_sources:
            summary[f"dataset_rows_{source['source']}"] = (
                source["row_count"] if source["available"] else None
            )

    result: Dict[str, Any] = {
        "metadata": {
            "report_type": report_type,
            "title": definition["title"],
            "generated_at": now,
            "project": "BYOVD Research",
            "dashboard_data_source": dashboard.get("source"),
            "selected_complete_run": dashboard.get("dashboard_run"),
        },
        "scope": report_scope,
        "summary": summary,
        "data_sources": data_sources,
        "evidence": evidence,
        "discrepancies": mismatches,
        "limitations": list(dict.fromkeys(limitations)),
        "warnings": list(dict.fromkeys(warnings)),
        "human_review_required": True,
    }
    if driver_identifier:
        result["metadata"]["driver_identifier"] = driver_identifier
    if report_type == "monitoring_history":
        statuses = [str(item.get("record", {}).get("Status", "")).lower() for item in evidence[0].get("records", [])]
        result["summary"].update({
            "monitoring_runs": len(statuses),
            "successful_runs": sum(status in {"success", "completed"} for status in statuses),
            "incomplete_or_failed_runs": sum(status not in {"success", "completed"} for status in statuses),
        })
    elif report_type == "alerts_notifications":
        alert_records = evidence[0].get("records", []) if evidence else []
        statuses = [str(item.get("record", {}).get("status", "")).lower() for item in alert_records]
        result["summary"].update({
            "persisted_alerts": len(alert_records),
            "open_alerts": sum(status == "open" for status in statuses),
            "resolved_alerts": sum(status == "resolved" for status in statuses),
        })
    return result


def report_csv(report: Dict[str, Any]) -> str:
    fields = (
        "record_type",
        "report_title",
        "report_type",
        "generated_at",
        "project",
        "source_file",
        "source",
        "source_available",
        "source_row_count",
        "source_last_modified",
        "source_error",
        "evidence_record_index",
        "driver_identifier",
        "driver_name",
        "sha256",
        "cve_id",
        "assessment_status",
        "evidence_limitation",
        "human_review_required",
        "field",
        "value",
    )
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    metadata = report["metadata"]
    report_fields = {
        "report_title": metadata["title"],
        "report_type": metadata["report_type"],
        "generated_at": metadata["generated_at"],
        "project": metadata["project"],
    }

    def serialized(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, (dict, list, tuple)):
            return json.dumps(value, ensure_ascii=False, sort_keys=True)
        return str(value)

    def write_row(record_type: str, **values: Any) -> None:
        row = {**report_fields, "record_type": record_type, **values}
        writer.writerow({key: serialized(row.get(key)) for key in fields})

    write_row(
        "report_metadata",
        source_file="report metadata",
        source="report",
        field="scope",
        value=report.get("scope", {}),
    )
    for source in report.get("data_sources", []):
        write_row(
            "source_metadata",
            source_file=source.get("filename"),
            source=source.get("source"),
            source_available=source.get("available"),
            source_row_count=source.get("row_count"),
            source_last_modified=source.get("last_modified"),
            source_error=source.get("error"),
            assessment_status="AVAILABLE" if source.get("available") else "UNAVAILABLE",
            evidence_limitation=source.get("error") or "",
            human_review_required=True,
            field="source_metadata",
            value="Source status and freshness",
        )
    for key, value in report.get("summary", {}).items():
        write_row("summary", field=key, value=value)

    wrote_record = False
    source_states = {source.get("source"): source for source in report.get("data_sources", [])}
    for dataset in report.get("evidence", []):
        source_state = source_states.get(dataset.get("source"), dataset)
        for evidence_index, item in enumerate(dataset.get("records", []), start=1):
            wrote_record = True
            trace = {
                "source_file": item.get("source_file"),
                "source": item.get("source"),
                "source_available": source_state.get("available"),
                "source_row_count": source_state.get("row_count"),
                "source_last_modified": source_state.get("last_modified"),
                "source_error": source_state.get("error"),
                "driver_identifier": item.get("driver_identifier"),
                "driver_name": item.get("driver_name"),
                "sha256": item.get("sha256"),
                "cve_id": item.get("cve_id"),
                "assessment_status": item.get("assessment_status"),
                "evidence_limitation": "; ".join(item.get("evidence_limitation", [])),
                "human_review_required": item.get("human_review_required"),
            }
            record = item.get("record") or {}
            for key, value in record.items():
                write_row(
                    "evidence",
                    **trace,
                    evidence_record_index=evidence_index,
                    field=key,
                    value=value,
                )
            if not record:
                write_row(
                    "evidence",
                    **trace,
                    evidence_record_index=1,
                    field="",
                    value="",
                )
    for warning in report.get("warnings", []):
        write_row("warning", field="warning", value=warning)
    for limitation in report.get("limitations", []):
        write_row("limitation", field="limitation", value=limitation)
    for discrepancy in report.get("discrepancies", []):
        write_row("discrepancy", field="discrepancy", value=discrepancy)
    if not wrote_record:
        write_row(
            "no_evidence",
            source_file="report metadata",
            source=report["metadata"]["report_type"],
            assessment_status="NO_EVIDENCE_RECORDS",
            evidence_limitation="No source evidence records were available for this report.",
            human_review_required=True,
        )
    return output.getvalue()


def report_pdf(report: Dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
    from xml.sax.saxutils import escape

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=14 * mm,
        leftMargin=14 * mm,
        topMargin=20 * mm,
        bottomMargin=16 * mm,
        title=report["metadata"]["title"],
        author="BYOVD Research",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], textColor=colors.HexColor("#10243A"), alignment=TA_LEFT, fontSize=20, leading=24))
    styles.add(ParagraphStyle(name="SectionTitle", parent=styles["Heading2"], textColor=colors.HexColor("#126E82"), fontSize=11, leading=14, spaceBefore=8, spaceAfter=5))
    styles.add(ParagraphStyle(name="SmallCell", parent=styles["BodyText"], fontName="Helvetica", fontSize=7, leading=9, wordWrap="CJK"))

    def para(value: Any) -> Paragraph:
        text = _text(value if value is not None else "Unavailable").encode("latin-1", "replace").decode("latin-1")
        text = escape(text).replace("\n", "<br/>")
        return Paragraph(text or "—", styles["SmallCell"])

    story: List[Any] = [
        Paragraph(escape(report["metadata"]["title"]), styles["ReportTitle"]),
        Paragraph(f"Generated: {escape(report['metadata']['generated_at'])} UTC · Scope: {escape(report['metadata']['dashboard_data_source'])}", styles["BodyText"]),
        Paragraph("DEFENSIVE RESEARCH · EVIDENCE ONLY · HUMAN REVIEW REQUIRED", styles["Heading3"]),
        Spacer(1, 4 * mm),
    ]

    summary = report.get("summary") or {}
    story.append(Paragraph("Executive Context", styles["SectionTitle"]))
    summary_rows = [[para("Metric"), para("Recorded value")]]
    for key, value in summary.items():
        summary_rows.append([para(key.replace("_", " ").title()), para(value)])
    if len(summary_rows) > 1:
        table = Table(summary_rows, colWidths=[72 * mm, 48 * mm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F7FA")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.extend([table, Spacer(1, 3 * mm)])

    story.append(Paragraph("Evidence Sources", styles["SectionTitle"]))
    source_rows = [[para("Source file"), para("Status"), para("Rows"), para("Last modified / limitation")]]
    for source in report.get("data_sources", []):
        source_rows.append([
            para(source.get("filename")),
            para("Available" if source.get("available") else "Unavailable"),
            para(source.get("row_count", 0)),
            para(source.get("last_modified") or source.get("error") or "—"),
        ])
    source_table = Table(source_rows, colWidths=[62 * mm, 30 * mm, 18 * mm, 90 * mm], repeatRows=1)
    source_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F7FA")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.extend([source_table, Spacer(1, 3 * mm)])

    story.append(Paragraph("Evidence Findings", styles["SectionTitle"]))
    evidence_rows = [[
        para("Source"),
        para("Driver / SHA256"),
        para("CVE"),
        para("Assessment"),
        para("Evidence limitation / review"),
    ]]
    for dataset in report.get("evidence", []):
        for item in dataset.get("records", []):
            limitation = "; ".join(item.get("evidence_limitation", []))
            record = item.get("record") or {}
            assessment = item.get("assessment_status") or _first(record, STATUS_FIELDS) or "not stated"
            evidence_rows.append([
                para(item.get("source_file")),
                para(f"{item.get('driver_name') or item.get('driver_identifier') or '—'} / {item.get('sha256') or 'SHA256 unavailable'}"),
                para(item.get("cve_id") or "—"),
                para(assessment),
                para((limitation or "Analyst review required.")[:500]),
            ])
    if len(evidence_rows) == 1:
        evidence_rows.append([para("—"), para("No evidence records available"), para("—"), para("Unavailable"), para("No evidence was fabricated.")])
    evidence_table = Table(evidence_rows, colWidths=[45 * mm, 58 * mm, 28 * mm, 43 * mm, 90 * mm], repeatRows=1)
    evidence_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#126E82")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F7FA")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([evidence_table, Spacer(1, 3 * mm)])

    story.append(Paragraph("Evidence Record Details", styles["SectionTitle"]))
    for dataset in report.get("evidence", []):
        for index, item in enumerate(dataset.get("records", []), start=1):
            record = item.get("record") or {}
            identity = item.get("driver_name") or item.get("driver_identifier") or "Driver unavailable"
            heading = (
                f"{item.get('source_file', dataset.get('filename', 'Source'))} · "
                f"{identity} · {item.get('cve_id') or 'No CVE'} · record {index}"
            )
            story.append(Paragraph(escape(heading), styles["BodyText"]))
            if not record:
                story.append(Paragraph("No source fields were present in this evidence row.", styles["SmallCell"]))
                continue
            for key, value in record.items():
                if isinstance(value, (dict, list, tuple)):
                    value_text = json.dumps(value, ensure_ascii=True, sort_keys=True)
                else:
                    value_text = _text(value if value is not None else "Unavailable")
                value_text = value_text.encode("latin-1", "replace").decode("latin-1")
                story.append(
                    Paragraph(
                        f"<b>{escape(str(key))}</b>: {escape(value_text).replace(chr(10), '<br/>')}",
                        styles["SmallCell"],
                    )
                )
            story.append(Spacer(1, 2 * mm))

    for heading, values in (
        ("Discrepancies", report.get("discrepancies", [])),
        ("Warnings", report.get("warnings", [])),
        ("Limitations and Analyst Review", report.get("limitations", [])),
    ):
        story.append(Paragraph(heading, styles["SectionTitle"]))
        if values:
            for value in values:
                text = value.get("issue", str(value)) if isinstance(value, dict) else str(value)
                story.append(Paragraph(f"• {escape(text)}", styles["BodyText"]))
        else:
            story.append(Paragraph("None recorded in the available evidence.", styles["BodyText"]))

    def page_footer(canvas, _document):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#126E82"))
        canvas.line(14 * mm, 12 * mm, landscape(A4)[0] - 14 * mm, 12 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#475569"))
        canvas.drawString(14 * mm, 8 * mm, "BYOVD Research · Evidence report · Human review required")
        canvas.drawRightString(landscape(A4)[0] - 14 * mm, 8 * mm, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    document.build(story, onFirstPage=page_footer, onLaterPages=page_footer)
    return buffer.getvalue()


def safe_report_filename(report: Dict[str, Any], extension: str) -> str:
    report_type = re.sub(r"[^a-z0-9_-]", "", str(report["metadata"]["report_type"]).lower())
    return f"byovd_{report_type}.{extension}"
