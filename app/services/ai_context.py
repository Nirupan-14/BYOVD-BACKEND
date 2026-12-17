from __future__ import annotations

import re

import pandas as pd
from typing import Any, Dict, List, Optional, Tuple

from app.services.analytics import get_driver, get_evidence_mismatches, list_risk, overview
from app.services.ai_data_retrieval import ai_data_retrieval
from app.services.data_loader import df_records, is_missing_hash, norm_hash, store

SHA_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

MAX_ROWS = 8
MAX_EVIDENCE = 20


def _unique(items: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for i in items:
        k = str(i).strip()
        if not k or k.lower() in seen:
            continue
        seen.add(k.lower())
        out.append(k)
    return out


def _is_valid_sha256(value: Any) -> bool:
    return bool(re.fullmatch(r"[a-fA-F0-9]{64}", norm_hash(value)))


def _driver_name_index() -> List[Tuple[str, str]]:
    df = store.df("drivers_enriched")
    if df.empty:
        df = store.df("drivers")
    names: List[Tuple[str, str]] = []
    if df.empty:
        return names
    name_col = "Name" if "Name" in df.columns else ("DriverName" if "DriverName" in df.columns else "")
    for row in df.to_dict(orient="records"):
        primary = str(row.get(name_col) or "").strip() if name_col else ""
        if not primary or primary.lower() in {"nan", "none"}:
            primary = next(
                (str(row.get(col) or "").strip() for col in ["OriginalFilename", "DisplayName"] if str(row.get(col) or "").strip()),
                "",
            )
        if not primary or primary.lower() in {"nan", "none"}:
            continue
        aliases = [primary]
        aliases.extend(str(row.get(col) or "").strip() for col in ["Name", "DriverName", "OriginalFilename", "DisplayName"])
        for alias_value in aliases:
            alias = alias_value.strip()
            if not alias or alias.lower() in {"nan", "none"}:
                continue
            names.append((alias.lower(), primary))
            stem = re.sub(r"\.[^.]+$", "", alias)
            if stem and stem.lower() != alias.lower():
                names.append((stem.lower(), primary))
    return sorted(set(names), key=lambda item: (-len(item[0]), item[0], item[1].lower()))


def extract_entities(question: str, driver: Optional[str] = None, sha256: Optional[str] = None, cve_id: Optional[str] = None, history: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    q = (question or "").strip()
    ql = q.lower()
    found_sha = norm_hash(sha256) if sha256 else ""
    if not found_sha:
        m = SHA_RE.search(q)
        if m:
            found_sha = norm_hash(m.group(0))
    if is_missing_hash(found_sha):
        found_sha = ""

    cves = [c.upper() for c in CVE_RE.findall(q)]
    if cve_id:
        cves.insert(0, cve_id.upper().strip())
    cves = _unique(cves)

    found_name = (driver or "").strip()
    if found_name:
        aliases = {original for alias, original in _driver_name_index() if alias == found_name.lower()}
        if len(aliases) == 1:
            found_name = next(iter(aliases))
    if not found_name and not found_sha:
        matched_names: List[Tuple[int, str]] = []
        for lname, orig in _driver_name_index():
            if len(lname) < 3:
                continue
            if re.search(r"(?<![a-z0-9_])" + re.escape(lname) + r"(?![a-z0-9_])", ql):
                matched_names.append((len(lname), orig))
        if matched_names:
            longest = max(length for length, _ in matched_names)
            best_names = {name for length, name in matched_names if length == longest}
            if len(best_names) == 1:
                found_name = next(iter(best_names))

    # follow-up context: use last mentioned driver/CVE from recent history
    if history and not found_name and not found_sha and not cves:
        hist_text = "\n".join([h.get("content", "") for h in history[-6:]])
        m = SHA_RE.search(hist_text)
        if m:
            found_sha = norm_hash(m.group(0))
        hc = [c.upper() for c in CVE_RE.findall(hist_text)]
        cves = _unique(hc[:2])
        if not found_sha:
            for lname, orig in _driver_name_index():
                if len(lname) >= 3 and re.search(r"(?<![a-z0-9_])" + re.escape(lname) + r"(?![a-z0-9_])", hist_text.lower()):
                    found_name = orig
                    break

    return {"sha256": found_sha, "name": found_name, "cve_ids": cves}


def _slim(record: Dict[str, Any], keys: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k in keys:
        if k in record and str(record.get(k) or "").strip() != "":
            out[k] = record.get(k)
    for k in ["ConfirmedVulnerable", "HumanReviewRequired", "CVE_ID", "Name", "DriverName", "SHA256", "DriverSHA256", "RiskCategory", "AnalysisStatus"]:
        if k in record and k not in out:
            out[k] = record.get(k)
    return out


def _df_stats(key: str) -> Dict[str, Any]:
    if key in {"monitoring_runs", "alerts"}:
        source = next((item for item in ai_data_retrieval.sources_snapshot() if item.get("key") == key), {})
        return {
            "source": key,
            "label": source.get("label", key),
            "csv": "manifest.json" if key == "monitoring_runs" else "alerts.json",
            "available": source.get("available", False),
            "row_count": source.get("row_count", 0),
            "last_modified": source.get("last_modified"),
            "error": source.get("error"),
        }
    st = store.get(key)
    return {"source": key, "label": st.label, "csv": st.path.name, "available": st.available, "row_count": st.row_count, "last_modified": st.last_modified, "error": st.error}


def _add_source(sources: List[Dict[str, Any]], seen: set, key: str) -> None:
    if key in seen:
        return
    seen.add(key)
    sources.append(_df_stats(key))


def _top_counts(df, col: str, n: int = 5) -> List[Dict[str, Any]]:
    if df.empty or col not in df.columns:
        return []
    s = df[col].astype(str).str.strip()
    s = s[~s.str.lower().isin(["", "nan", "none", "unknown"])]
    vc = s.value_counts().head(n)
    return [{"name": str(k), "count": int(v)} for k, v in vc.items()]


def _query_rows(df, q: str, cols: List[str], limit: int = MAX_ROWS) -> List[Dict[str, Any]]:
    if df.empty or not q:
        return []
    mask = None
    ql = q.lower()
    for c in cols:
        if c not in df.columns:
            continue
        m = df[c].astype(str).str.lower().str.contains(re.escape(ql), na=False)
        mask = m if mask is None else (mask | m)
    if mask is None:
        return []
    return df_records(df[mask].head(limit))


def _intent(question: str) -> Dict[str, bool]:
    q = (question or "").lower().strip()
    q_clean = re.sub(r"[^a-z0-9\s']", " ", q).strip()
    casual_phrases = {
        "hi","hello","hey","hey there","hi there","yo","sup","good morning","good afternoon","good evening",
        "thanks","thank you","thx","ok","okay","cool","nice","great","who are you","what can you do","help",
        "how are you","how are you doing","hows it going","how is it going","what's up","whats up","good day"
    }
    casual = q_clean in casual_phrases or any(q_clean.startswith(p+" ") for p in ["hi","hello","hey","thanks","thank you"])
    conceptual = any(x in q for x in [
        "what is byovd","what is a byovd","explain byovd","what is cve","what is nvd","what is kernel driver","what is a driver",
        "what is sha256","what is blocklist","how does","explain ","difference between","what does","why is security","cybersecurity",
        "ai model","llm","prompt injection","malware","edr","soc","vulnerab","exploit","threat","attack","defen","mitre","siem",
        "ransomware","phishing","hardening","zero trust","what is ai","how can ai help"
    ])
    project = any(x in q for x in [
        "how many drivers","total drivers","driver count","number of drivers","running driver","stopped driver","drivers are running","drivers are stopped",
        "missing sha","missing hash","no sha","invalid signature","unsigned","top companies","which companies","company has the most",
        "search","find driver","look up","cve-","nvd results","critical","high severity","blocklist match","microsoft blocklist","no sha256 match","no hash match",
        "risk assessment","manual review","investigation priority","highest risk","top risk","incomplete evidence","summary","summarise","summarize","overview",
        "current research dataset","generate a complete research report","compare driver metadata","inconsisten","live scan","scan my computer","scan this machine",
        "applessd","dataset","csv","inventory","which drivers","show drivers","list drivers","drivers with","drivers have","driver has"
    ])
    # pure conceptual/greeting should not trigger project CSV pull
    if (casual or conceptual) and not any(x in q for x in [
        "how many", "which drivers", "show drivers", "list drivers", "our ", "my ", "project", "dataset",
        "csv", "inventory", "scan", "applessd", "this driver", "for this driver", "in my", "from my",
        "nvd candidate", "driver-level", "driver level", "cve evidence", "validated cve", "applicability",
    ]):
        project = False
    cve_pipeline = any(term in q for term in [
        "nvd candidate", "keyword candidate", "validated cve", "applicability", "cve evidence",
        "driver-level evidence", "driver level evidence", "candidate review", "excluded candidate",
    ])
    investigation_drivers = (
        "which drivers" in q and any(term in q for term in ["investigat", "risk", "review"])
    ) or any(term in q for term in ["drivers requiring investigation", "drivers to investigate", "which drivers should i investigate"])
    return {
        "casual": casual,
        "conceptual_security": conceptual and not project,
        "project_data": project,
        "count_drivers": any(x in q for x in ["how many drivers", "total drivers", "driver count", "number of drivers"]),
        "running": "running" in q,
        "stopped": "stopped" in q,
        "missing_sha": ("missing sha" in q or "missing hash" in q or "no sha" in q),
        "invalid_sig": ("invalid signature" in q or "unsigned" in q or ("signature" in q and "invalid" in q)),
        "companies": ("company" in q or "vendor" in q) and any(x in q for x in ["most", "top", "count", "which"]),
        "search_driver": ("search" in q or "find driver" in q or "look up" in q),
        "cve": ("cve" in q or "vulnerability" in q or "nvd" in q),
        "critical_high": ("critical" in q or "high severity" in q or "high-severity" in q),
        "blocklist": ("blocklist" in q or "deny" in q or "microsoft" in q),
        "no_sha_match": ("no sha256 match" in q or "no hash match" in q),
        "risk": ("risk" in q or "manual review" in q or "investigation priority" in q or "investigation" in q),
        "highest_risk": ("highest risk" in q or "top risk" in q or "highest investigation" in q),
        "investigation_drivers": investigation_drivers,
        "cve_pipeline": cve_pipeline,
        "incomplete": ("incomplete evidence" in q or ("unknown" in q and "evidence" in q)),
        "summary": any(x in q for x in ["summary", "summarise", "summarize", "overview", "current research dataset"]),
        "report": "report" in q,
        "compare": ("compare" in q or "inconsisten" in q),
        "live_scan": ("live scan" in q or "scan my computer" in q or "scan this machine" in q),
    }


def build_evidence_context(*, question: str, driver: Optional[str] = None, sha256: Optional[str] = None, cve_id: Optional[str] = None, history: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    entities = extract_entities(question, driver=driver, sha256=sha256, cve_id=cve_id, history=history)
    intent = _intent(question)
    q = (question or "").strip()
    ql = q.lower()
    evidence: List[Dict[str, Any]] = []
    citations: List[Dict[str, Any]] = []
    warnings: List[str] = []
    limitations: List[str] = [
        "This answer is grounded only on retrieved project CSV evidence.",
        "This is the imported project inventory/dataset view, not a live scan of the actual Windows computer.",
        "No claim of vulnerability is made without sufficient driver-level evidence.",
        "No claim of safety is made because a record/match is absent.",
        "Human review is required for driver/CVE applicability decisions.",
    ]
    if intent["live_scan"]:
        warnings.append("No live Windows scan was performed by this assistant. Results below are from imported project CSV datasets only.")

    sources_used: List[Dict[str, Any]] = []
    seen_sources: set = set()

    ov = overview()
    for w in ov.get("warnings", [])[:8]:
        warnings.append(f"[{w.get('code')}] {w.get('message')}")

    # Casual/conceptual questions: respond helpfully without forcing CSV dump, but keep guardrails.
    if intent["casual"] and not intent["project_data"] and not entities["name"] and not entities["sha256"] and not entities["cve_ids"]:
        context_lines = [
            "MODE: CASUAL/GENERAL",
            "No CSV evidence retrieval required for this message.",
            "Respond naturally and briefly. If relevant, mention you can analyze BYOVD drivers/CVEs/blocklist/risk from local project CSVs.",
            "Do not claim live scanning or make vulnerability claims."
        ]
        return {
            "entities": entities, "intent": intent, "driver": None, "risk": None, "blocklist": None, "cves": [], "evidence_records": [], "cve_lookup_rows": [],
            "sources_used": [], "evidence": [], "citations": [], "warnings": [], "limitations": ["General conversation response (no project CSV lookup needed)."], "human_review_required": False,
            "context_text": "\n".join(context_lines)
        }

    if intent["conceptual_security"] and not intent["project_data"] and not intent["cve_pipeline"] and not entities["name"] and not entities["sha256"] and not entities["cve_ids"]:
        context_lines = [
            "MODE: GENERAL SECURITY/AI QUESTION",
            "No specific project CSV evidence required unless user asks about project data.",
            "Give a clear, accurate, defensive explanation. Be practical and easy to understand.",
            "If the question touches BYOVD/drivers, explain safely (no exploitation steps).",
            "State assumptions when needed; do not invent project-specific facts."
        ]
        return {
            "entities": entities, "intent": intent, "driver": None, "risk": None, "blocklist": None, "cves": [], "evidence_records": [], "cve_lookup_rows": [],
            "sources_used": [], "evidence": [], "citations": [], "warnings": [], "limitations": ["General explanation only; not based on project CSV records unless requested."], "human_review_required": False,
            "context_text": "\n".join(context_lines)
        }

    # General summary/stats intent
    project_query = intent["project_data"] or any([
        intent["summary"], intent["count_drivers"], intent["running"], intent["stopped"], intent["missing_sha"],
        intent["invalid_sig"], intent["companies"], intent["search_driver"], intent["cve"], intent["cve_pipeline"],
        intent["critical_high"], intent["blocklist"], intent["no_sha_match"], intent["risk"],
        intent["investigation_drivers"], intent["highest_risk"], intent["incomplete"], intent["report"], intent["compare"],
    ])
    if project_query and (
        intent["summary"] or intent["count_drivers"] or intent["running"] or intent["stopped"] or intent["missing_sha"]
        or intent["invalid_sig"] or intent["companies"] or intent["investigation_drivers"]
        or (not entities["name"] and not entities["sha256"] and not entities["cve_ids"] and not intent["cve"] and not intent["blocklist"] and not intent["risk"])
    ):
        for k in ["drivers_enriched", "blocklist", "nvd", "risk", "driver_level", "applicability"]:
            _add_source(sources_used, seen_sources, k)
        evidence.append({"source": "overview", "label": "Project dataset KPIs (Python-calculated from CSVs)", "record": ov.get("kpis", {})})
        citations.append({"source": "overview", "ref": "overview.kpis", "note": "Aggregated from available CSV outputs"})
        ddf = store.df("drivers_enriched")
        if ddf.empty:
            ddf = store.df("drivers")
        if not ddf.empty:
            if intent["companies"] or intent["summary"]:
                top_companies = _top_counts(ddf, "CompanyName", 10)
                evidence.append({"source": "drivers_enriched", "label": "Top companies by driver count (Python-calculated)", "record": {"top_companies": top_companies}})
                citations.append({"source": "drivers_enriched", "ref": "drivers_enriched.CompanyName.value_counts", "note": "Company distribution"})
            if intent["missing_sha"] or intent["summary"]:
                missing_rows = ddf[~ddf["SHA256"].astype(str).map(_is_valid_sha256)] if "SHA256" in ddf.columns else ddf.head(0)
                cols = [c for c in ["Name", "SHA256", "PathName", "PathExists", "SignatureStatus"] if c in missing_rows.columns]
                evidence.append({"source": "drivers_enriched", "label": "Missing/invalid SHA256 drivers (sample)", "record": {"count": int(len(missing_rows)), "rows": df_records(missing_rows[cols].head(8)) if (not missing_rows.empty and cols) else []}})
                citations.append({"source": "drivers_enriched", "ref": "drivers_enriched.SHA256 missing", "note": "Rows with missing/invalid SHA256"})
            if intent["invalid_sig"] or intent["summary"]:
                sig_col = "SignatureStatus" if "SignatureStatus" in ddf.columns else None
                if sig_col:
                    bad = ddf[~ddf[sig_col].astype(str).str.lower().str.strip().isin(["signed", "valid", "trusted"])]
                    # keep only explicit bad/unknown-like statuses except empty? safer: show status distribution
                    dist = _top_counts(ddf, sig_col, 10)
                    evidence.append({"source": "drivers_enriched", "label": "Signature status distribution (Python-calculated)", "record": {"distribution": dist, "non_signed_or_unknown_count_estimate": int(len(bad))}})
                    citations.append({"source": "drivers_enriched", "ref": "drivers_enriched.SignatureStatus", "note": "Signature status distribution; review statuses manually"})
            if intent["running"] or intent["stopped"] or intent["summary"]:
                state_dist = _top_counts(ddf, "State", 10) if "State" in ddf.columns else []
                evidence.append({"source": "drivers_enriched", "label": "Driver state distribution (Python-calculated)", "record": {"state_distribution": state_dist}})
                citations.append({"source": "drivers_enriched", "ref": "drivers_enriched.State", "note": "Running/stopped state counts"})

    # Driver-specific
    driver_detail = None
    lookup = entities["sha256"] or entities["name"]
    if lookup:
        driver_detail = get_driver(lookup)
        if driver_detail:
            warnings.extend(
                item.get("message", "Driver evidence includes a linkage warning.")
                for item in driver_detail.get("warnings", [])
            )
        else:
            warnings.append(f"Driver '{lookup}' was not found in the project inventory; no driver-specific metadata or hash-linked assessments can be asserted.")
            _add_source(sources_used, seen_sources, "drivers_enriched")
            evidence.append({
                "source": "drivers_enriched",
                "label": "Driver inventory lookup",
                "record": {"requested_identifier": lookup, "found": False},
            })
            citations.append({
                "source": "drivers_enriched",
                "ref": f"driver_lookup:{lookup}",
                "note": "No matching driver identity in the project inventory.",
            })

    selected_driver = driver_detail["driver"] if driver_detail else None
    selected_risk = driver_detail.get("risk") if driver_detail else None
    selected_blocklist = driver_detail.get("blocklist") if driver_detail else None
    selected_cves = (driver_detail.get("cve_records") or [])[:MAX_ROWS] if driver_detail else []
    selected_validated = (driver_detail.get("validated_cve_records") or [])[:MAX_ROWS] if driver_detail else []
    selected_applicability = (driver_detail.get("applicability_records") or [])[:MAX_ROWS] if driver_detail else []
    selected_candidate_review = (driver_detail.get("candidate_review_records") or [])[:MAX_ROWS] if driver_detail else []
    selected_excluded_candidates = (driver_detail.get("excluded_candidate_records") or [])[:MAX_ROWS] if driver_detail else []
    selected_cve_evidence = (driver_detail.get("cve_evidence_records") or [])[:MAX_ROWS] if driver_detail else []
    selected_evidence = (driver_detail.get("evidence_records") or [])[:MAX_ROWS] if driver_detail else []

    if selected_driver:
        for k in ["drivers_enriched", "blocklist", "nvd", "validated_cve", "applicability", "cve_evidence", "driver_level", "risk"]:
            _add_source(sources_used, seen_sources, k)
        d = selected_driver
        evidence.append({"source": "drivers_enriched", "label": f"Driver metadata: {d.get('Name','')}", "record": _slim(d, ["Name","DisplayName","State","ServiceType","PathName","ResolvedPath","PathExists","SHA256","FileVersion","ProductVersion","CompanyName","ProductName","OriginalFilename","SignatureStatus","SignerSubject"])})
        citations.append({"source": "drivers_enriched", "ref": f"driver:{d.get('Name','')}", "note": "Driver inventory/metadata record"})
    if selected_blocklist:
        evidence.append({"source": "blocklist_results", "label": "Microsoft blocklist analysis", "record": _slim(selected_blocklist, ["Name","SHA256","AnalysisStatus","MatchedRuleID","MatchedFriendlyName","CompanyName","SignatureStatus"])})
        citations.append({"source": "blocklist_results", "ref": f"blocklist:{selected_blocklist.get('Name','')}", "note": "SHA256 deny-rule comparison result"})
    for r in selected_cves:
        evidence.append({"source": "nvd_results", "label": f"NVD candidate: {r.get('CVE_ID','')}", "record": _slim(r, ["DriverName","Name","DriverSHA256","SHA256","CVE_ID","Severity","CVSSScore","Description","NVD_URL","ValidationStatus","ApplicabilityStatus"])})
        citations.append({"source": "nvd_results", "ref": f"nvd:{r.get('DriverName', r.get('Name',''))}:{r.get('CVE_ID','')}", "note": "NVD search candidate; not a driver vulnerability confirmation"})
    for r in selected_validated:
        evidence.append({"source": "validated_cve_results", "label": f"Validated CVE record: {r.get('CVE_ID','')}", "record": _slim(r, ["DriverName","DriverSHA256","CVE_ID","ValidationStatus","ValidationReason","ConfirmedVulnerable","HumanReviewRequired"])})
        citations.append({"source": "validated_cve_results", "ref": f"validated_cve:{r.get('DriverName','')}:{r.get('CVE_ID','')}", "note": "CVE validation stage"})
    for r in selected_applicability:
        evidence.append({"source": "applicability_results", "label": f"CVE applicability assessment: {r.get('CVE_ID','')}", "record": _slim(r, ["DriverName","DriverSHA256","CVE_ID","ApplicabilityStatus","ApplicabilityReason","DriverComponentAssessment","ConfirmedVulnerable","HumanReviewRequired"])})
        citations.append({"source": "applicability_results", "ref": f"applicability:{r.get('DriverName','')}:{r.get('CVE_ID','')}", "note": "CVE applicability stage"})
    if selected_risk:
        evidence.append({"source": "driver_risk_assessment", "label": "Risk assessment", "record": _slim(selected_risk, ["Name","SHA256","RiskPriorityScore","RiskCategory","BlocklistAssessment","DriverLevelCVEAssessment","CVEIDs","CVERecordsFound","UniqueCVECount","HighestCVSSScore","HighestCVESeverity","SignatureAssessment","HumanReviewRequired","EvidenceLinkStatus","EvidenceLinkNote","RiskAssessmentReason"])})
        citations.append({"source": "driver_risk_assessment", "ref": f"risk:{selected_risk.get('Name','')}", "note": "Research prioritisation (not exploitability proof)"})
    for r in selected_cve_evidence:
        evidence.append({"source": "cve_evidence_results", "label": f"CVE evidence verification: {r.get('CVE_ID','')}", "record": _slim(r, ["DriverName","DriverSHA256","CVE_ID","NVDStatus","EvidenceAssessment","EvidenceNote","CPEIdentityEvidence","NVD_Vulnerable_CPE_Criteria","NVD_Version_Boundaries","DriverComponentAssessment","ConfirmedVulnerable","HumanReviewRequired","NVD_API_URL"])})
        citations.append({"source": "cve_evidence_results", "ref": f"cve_evidence:{r.get('DriverName','')}:{r.get('CVE_ID','')}", "note": "CVE evidence verification output"})
    for r in selected_candidate_review:
        evidence.append({"source": "candidate_review", "label": f"Retained candidate review: {r.get('CVE_ID','')}", "record": _slim(r, ["DriverName","DriverSHA256","CVE_ID","CandidateReviewStatus","ReviewReason","DriverLevelAssessment","HumanReviewRequired"])})
        citations.append({"source": "candidate_review", "ref": f"candidate_review:{r.get('DriverName','')}:{r.get('CVE_ID','')}", "note": "Retained candidate-review output"})
    for r in selected_excluded_candidates:
        evidence.append({"source": "excluded_keyword_noise", "label": f"Excluded candidate: {r.get('CVE_ID','')}", "record": _slim(r, ["DriverName","DriverSHA256","CVE_ID","ExclusionReason","CandidateReviewStatus"])})
        citations.append({"source": "excluded_keyword_noise", "ref": f"excluded_candidate:{r.get('DriverName','')}:{r.get('CVE_ID','')}", "note": "Excluded candidate output"})
    for r in selected_evidence:
        evidence.append({"source": "driver_level_results", "label": f"Driver-level assessment record: {r.get('CVE_ID','')}", "record": _slim(r, ["DriverName","DriverSHA256","CVE_ID","Description","NVD_Severity","NVD_CVSSScore","CVEReferencedDriverFiles","DriverComponentAssessment","DriverLevelAssessment","ProductVersionAssessment","ProductVersionEvidence","DriverFileVersionRecorded","ProductVersionUsedForComparison","DriverLevelEvidenceNote","ConfirmedVulnerable","HumanReviewRequired","NVD_URL"])})
        citations.append({"source": "driver_level_results", "ref": f"driver_level:{r.get('DriverName','')}:{r.get('CVE_ID','')}", "note": "Driver-level assessment output; inspect component/status fields before treating it as direct driver evidence."})
    if driver_detail and selected_driver:
        driver_hash = norm_hash(selected_driver.get("SHA256") or selected_driver.get("DriverSHA256"))
        driver_name = str(selected_driver.get("Name") or selected_driver.get("DriverName") or "").strip().lower()
        for mismatch in get_evidence_mismatches():
            mismatch_hash = norm_hash(mismatch.get("driver_sha256"))
            mismatch_name = str(mismatch.get("driver_name") or "").strip().lower()
            if (driver_hash and mismatch_hash == driver_hash) or (driver_name and mismatch_name == driver_name):
                warnings.append(mismatch["issue"])
                evidence.append({"source": "evidence_discrepancy", "label": "Risk CSV and driver-level evidence discrepancy", "record": mismatch})
                citations.append({"source": "driver_risk_assessment / driver_level_results", "ref": f"discrepancy:{mismatch.get('driver_name','')}:{mismatch.get('driver_sha256','')}", "note": "Original CSV values are retained; linked evidence is not silently merged."})

    # CVE pipeline and exact CVE lookups retain each processing stage as a separate source.
    cve_rows: List[Dict[str, Any]] = []
    cve_stages = [
        ("nvd", "nvd_results", "NVD candidate", "Severity"),
        ("validated_cve", "validated_cve_results", "Validated CVE", "ValidationStatus"),
        ("applicability", "applicability_results", "Applicability assessment", "ApplicabilityStatus"),
        ("cve_evidence", "cve_evidence_results", "CVE evidence verification", "EvidenceAssessment"),
        ("driver_level", "driver_level_results", "Driver-level assessment", "DriverLevelAssessment"),
        ("non_driver", "candidate_review", "Retained candidate review", "CandidateReviewStatus"),
        ("excluded_candidates", "excluded_keyword_noise", "Excluded candidate", "ExclusionReason"),
    ]
    if intent["cve_pipeline"] or entities["cve_ids"]:
        for key, _, _, _ in cve_stages:
            _add_source(sources_used, seen_sources, key)
    if intent["cve_pipeline"]:
        for key, source_name, label, status_column in cve_stages:
            stage = store.get(key)
            stage_df = store.df(key)
            cve_count = (
                int(stage_df["CVE_ID"].astype(str).str.strip().str.upper().replace("", pd.NA).dropna().nunique())
                if "CVE_ID" in stage_df.columns else 0
            )
            records_with_cve_id = (
                int(stage_df["CVE_ID"].astype(str).str.strip().ne("").sum())
                if "CVE_ID" in stage_df.columns else 0
            )
            confirmed_count = (
                int(stage_df["ConfirmedVulnerable"].astype(str).str.strip().str.upper().isin({"YES", "TRUE"}).sum())
                if "ConfirmedVulnerable" in stage_df.columns else None
            )
            human_review_count = (
                int(stage_df["HumanReviewRequired"].astype(str).str.strip().str.upper().isin({"YES", "TRUE"}).sum())
                if "HumanReviewRequired" in stage_df.columns else None
            )
            status_distribution = _top_counts(stage_df, status_column, 12)
            evidence.append({
                "source": source_name,
                "label": f"{label} stage summary",
                "record": {
                    "source_file": stage.path.name,
                    "available": stage.available,
                    "record_count": stage.row_count if stage.available else None,
                    "records_with_cve_id": records_with_cve_id if stage.available else None,
                    "records_without_cve_id": max(stage.row_count - records_with_cve_id, 0) if stage.available else None,
                    "unique_cve_ids": cve_count if stage.available else None,
                    "status_distribution": status_distribution,
                    "confirmed_vulnerable_yes": confirmed_count if stage.available else None,
                    "human_review_required_yes": human_review_count if stage.available else None,
                    "interpretation": (
                        "NVD search candidates are not validated driver vulnerabilities."
                        if key == "nvd"
                        else "Assessment output is evidence for review; product or different-component matches do not establish driver vulnerability."
                        if key == "driver_level"
                        else None
                    ),
                },
            })
            citations.append({
                "source": source_name,
                "ref": f"{stage.path.name} stage summary",
                "note": "Stage counts are separate outputs and are not interchangeable or additive.",
            })
    if entities["cve_ids"]:
        for cve in entities["cve_ids"][:3]:
            matched_rows = 0
            for key, source_name, label, _ in cve_stages:
                stage_df = store.df(key)
                if stage_df.empty or "CVE_ID" not in stage_df.columns:
                    continue
                matches = stage_df[stage_df["CVE_ID"].astype(str).str.upper().str.strip() == cve]
                rows = df_records(matches.head(MAX_ROWS))
                for row in rows:
                    matched_rows += 1
                    record = _slim(row, list(row.keys()))
                    evidence.append({
                        "source": source_name,
                        "label": f"{label} record for {cve}",
                        "record": record,
                    })
                    citations.append({
                        "source": source_name,
                        "ref": f"{store.get(key).path.name}:{cve}",
                        "note": f"Exact CVE ID match in {label.lower()} source.",
                    })
                    cve_rows.append(row)
            if not matched_rows:
                warnings.append(f"{cve} was not found in the available NVD/validation/applicability/evidence CSV records.")
                evidence.append({
                    "source": "cve_lookup",
                    "label": f"Exact local CVE lookup: {cve}",
                    "record": {"CVE_ID": cve, "found": False, "source_files_checked": [store.get(key).path.name for key, _, _, _ in cve_stages]},
                })
                citations.append({
                    "source": "local CVE lookup",
                    "ref": cve,
                    "note": "No matching record was found in the listed project evidence stages.",
                })
    elif intent["cve"] and not intent["cve_pipeline"] and not selected_driver:
        nvd = store.df("nvd")
        if not nvd.empty:
            uniq = int(nvd["CVE_ID"].astype(str).str.strip().replace("", pd.NA).dropna().nunique()) if "CVE_ID" in nvd.columns else 0
            evidence.append({
                "source": "nvd_results",
                "label": "NVD candidate dataset statistics (Python-calculated)",
                "record": {"nvd_candidate_records": int(nvd["CVE_ID"].astype(str).str.strip().ne("").sum()) if "CVE_ID" in nvd.columns else 0, "unique_cve_ids": uniq, "severity_distribution": _top_counts(nvd, "Severity", 10)},
            })
            citations.append({"source": "nvd_results", "ref": "nvd_results.CVE_ID/Severity", "note": "NVD candidates are search results, not confirmed driver vulnerabilities."})
            candidate_rows = df_records(nvd.head(MAX_ROWS))
            cve_rows.extend(candidate_rows)
            for row in candidate_rows:
                evidence.append({
                    "source": "nvd_results",
                    "label": f"NVD keyword candidate: {row.get('CVE_ID','')}",
                    "record": _slim(row, ["DriverName","Name","DriverSHA256","SHA256","CVE_ID","Description","Severity","CVSSScore","NVD_URL"]),
                })

    # Blocklist-specific
    if intent["blocklist"] or (selected_blocklist is not None):
        _add_source(sources_used, seen_sources, "blocklist")
        bdf = store.df("blocklist")
        if not bdf.empty:
            total = int(len(bdf))
            matched = int((bdf.get("AnalysisStatus", "").astype(str).str.upper() == "MATCH_FOUND").sum()) if "AnalysisStatus" in bdf.columns else 0
            no_match = int((bdf.get("AnalysisStatus", "").astype(str).str.upper() == "NO_SHA256_MATCH").sum()) if "AnalysisStatus" in bdf.columns else 0
            missing = int((bdf.get("AnalysisStatus", "").astype(str).str.upper() == "BLOCKLIST_HASH_UNAVAILABLE").sum()) if "AnalysisStatus" in bdf.columns else 0
            dist = _top_counts(bdf, "AnalysisStatus", 10)
            evidence.append({"source": "blocklist_results", "label": "Blocklist results stats (Python-calculated)", "record": {"total_rows": total, "match_found": matched, "no_sha256_match": no_match, "blocklist_hash_unavailable": missing, "status_distribution": dist}})
            citations.append({"source": "blocklist_results", "ref": "blocklist_results.AnalysisStatus", "note": "Blocklist matching outcomes"})
            if intent["no_sha_match"]:
                rows = bdf[bdf["AnalysisStatus"].astype(str).str.upper() == "NO_SHA256_MATCH"].head(MAX_ROWS) if "AnalysisStatus" in bdf.columns else bdf.head(0)
                if not rows.empty:
                    cols = [c for c in ["Name","SHA256","AnalysisStatus","CompanyName"] if c in rows.columns]
                    evidence.append({"source": "blocklist_results", "label": "Drivers with NO_SHA256_MATCH (sample)", "record": {"count": int((bdf["AnalysisStatus"].astype(str).str.upper()=="NO_SHA256_MATCH").sum()), "rows": df_records(rows[cols])}})
            if "match" in ql and "how many" not in ql:
                rows = bdf[bdf["AnalysisStatus"].astype(str).str.upper() == "MATCH_FOUND"].head(MAX_ROWS) if "AnalysisStatus" in bdf.columns else bdf.head(0)
                if not rows.empty:
                    cols = [c for c in ["Name","SHA256","AnalysisStatus","MatchedRuleID","MatchedFriendlyName"] if c in rows.columns]
                    evidence.append({"source": "blocklist_results", "label": "Drivers with MATCH_FOUND (sample)", "record": {"rows": df_records(rows[cols])}})

    # Risk-specific / manual review / incomplete / highest
    if intent["risk"] or intent["highest_risk"] or intent["incomplete"] or selected_risk is not None:
        _add_source(sources_used, seen_sources, "risk")
        rdf = store.df("risk")
        if not rdf.empty:
            cat_dist = _top_counts(rdf, "RiskCategory", 10)
            hr = int((rdf["HumanReviewRequired"].astype(str).str.upper() == "YES").sum()) if "HumanReviewRequired" in rdf.columns else 0
            inc = int((rdf["RiskCategory"].astype(str).str.upper() == "INCOMPLETE_EVIDENCE").sum()) if "RiskCategory" in rdf.columns else 0
            evidence.append({"source": "driver_risk_assessment", "label": "Risk assessment stats (Python-calculated)", "record": {"total_rows": int(len(rdf)), "human_review_required_yes": hr, "incomplete_evidence_count": inc, "risk_category_distribution": cat_dist}})
            citations.append({"source": "driver_risk_assessment", "ref": "driver_risk_assessment.RiskCategory/HumanReviewRequired", "note": "Risk prioritisation counts"})
            if intent["highest_risk"] or intent["risk"] or intent["summary"]:
                res = list_risk(page_size=MAX_ROWS, sort_by="RiskPriorityScore", sort_dir="desc")
                rows = [ _slim(r, ["Name","RiskPriorityScore","RiskCategory","DriverLevelCVEAssessment","BlocklistAssessment","CVEIDs","ConfirmedVulnerable","HumanReviewRequired","RiskAssessmentReason"]) for r in res.get("items", [])[:MAX_ROWS] ]
                evidence.append({"source": "driver_risk_assessment", "label": "Top risk-prioritised drivers (sample)", "record": {"rows": rows}})
            if intent["incomplete"]:
                res = list_risk(category="INCOMPLETE_EVIDENCE", page_size=20)
                rows = [ _slim(r, ["Name","SHA256","RiskCategory","BlocklistAssessment","DriverLevelCVEAssessment","EvidenceLinkStatus","HumanReviewRequired","ConfirmedVulnerable","RiskAssessmentReason"]) for r in res.get("items", []) ]
                evidence.append({"source": "driver_risk_assessment", "label": "Drivers with INCOMPLETE_EVIDENCE", "record": {"count": res.get("total", 0), "rows": rows}})
                citations.append({"source": "driver_risk_assessment", "ref": "driver_risk_assessment.RiskCategory=INCOMPLETE_EVIDENCE", "note": "Incomplete evidence drivers"})
            if intent["investigation_drivers"]:
                categories = rdf["RiskCategory"].astype(str).str.upper() if "RiskCategory" in rdf.columns else pd.Series("", index=rdf.index)
                investigation = rdf[categories != "NO_DIRECT_RISK_SIGNAL_FOUND"]
                rows = [
                    _slim(row, ["Name","DriverName","SHA256","DriverSHA256","RiskCategory","RiskPriorityScore","ConfirmedVulnerable","HumanReviewRequired","RiskAssessmentReason"])
                    for row in df_records(investigation.head(20))
                ]
                evidence.append({
                    "source": "driver_risk_assessment",
                    "label": "Drivers requiring investigation (RiskCategory is not NO_DIRECT_RISK_SIGNAL_FOUND)",
                    "record": {"count": int(len(investigation)), "rows": rows, "records_truncated": len(investigation) > len(rows)},
                })
                citations.append({
                    "source": "driver_risk_assessment",
                    "ref": "driver_risk_assessment.RiskCategory",
                    "note": "List includes categories requiring investigation; priority is not vulnerability confirmation.",
                })

    # Search/list drivers by text when asked and no single driver resolved
    if (intent["search_driver"] or ("which drivers" in ql and not selected_driver)) and not selected_driver:
        ddf = store.df("drivers_enriched")
        if ddf.empty:
            ddf = store.df("drivers")
        # try to use a meaningful token from question
        tokens = [t for t in re.split(r"[^a-zA-Z0-9_.-]+", q) if len(t) >= 4 and t.lower() not in {"which","drivers","driver","have","with","show","find","search","list","most","many","missing","signature","invalid","highest","risk","blocklist","microsoft","cves","vulnerabilities"}]
        term = tokens[-1] if tokens else ""
        if term:
            rows = _query_rows(ddf, term, ["Name","DisplayName","OriginalFilename","CompanyName","SHA256"], limit=8)
            if rows:
                _add_source(sources_used, seen_sources, "drivers_enriched")
                evidence.append({"source": "drivers_enriched", "label": f"Driver search results for '{term}' (sample)", "record": {"term": term, "rows": [_slim(r, ["Name","DisplayName","CompanyName","State","SHA256","SignatureStatus","PathExists"]) for r in rows]}})
                citations.append({"source": "drivers_enriched", "ref": f"drivers_enriched search:{term}", "note": "Text match over driver metadata"})

    # Monitoring/comparison/alerts retrieval (actual project artifacts)
    if any(x in ql for x in ["monitor", "scan", "latest scan", "last scan", "comparison", "compare scans", "changed", "new alert", "alerts", "notification", "discovered in the latest", "latest run"]):
        mon = ai_data_retrieval.monitoring_summary(limit=100)
        alerts = ai_data_retrieval.stored_alerts_summary(limit=5)
        for k in ["monitoring_runs", "alerts", "risk", "driver_level"]:
            _add_source(sources_used, seen_sources, k)
        runs = mon.get("runs") or []
        latest_run = runs[0] if runs else {}
        completed_runs = [
            run for run in runs
            if str(run.get("status") or "").strip().lower() in {"success", "completed"}
        ]
        latest_completed = completed_runs[0] if completed_runs else {}
        latest_stats = {
            "run_id": latest_run.get("run_id"),
            "status": latest_run.get("status"),
            "started_at": latest_run.get("started_at"),
            "ended_at": latest_run.get("ended_at"),
            "source_file": "manifest.json" if latest_run else None,
        }
        completed_stats = {
            "run_id": latest_completed.get("run_id"),
            "status": latest_completed.get("status"),
            "started_at": latest_completed.get("started_at"),
            "ended_at": latest_completed.get("ended_at"),
            "source_file": "manifest.json" if latest_completed else None,
        }
        run_id = latest_completed.get("run_id")
        if run_id:
            drv = ai_data_retrieval.monitoring_run_driver_counts(str(run_id))
            if drv:
                completed_stats.update(drv)
        if not completed_runs:
            warnings.append("No completed monitoring scan is available in the stored run manifests.")
        if mon.get("manifest_errors"):
            warnings.append(f"{len(mon['manifest_errors'])} monitoring manifest file(s) could not be read; those runs were excluded.")
        evidence.append({
            "source": "monitoring_runs",
            "label": "Recent monitoring runs and latest comparison (actual manifests/comparison)",
            "record": {
                "latest_run_attempt": latest_stats,
                "latest_completed_run": completed_stats if latest_completed else None,
                "recent_runs": runs[:5],
                "manifest_errors": mon.get("manifest_errors", [])[:10],
                "latest_comparison_status": (mon.get("latest_comparison") or {}).get("status"),
                "latest_comparison_summary": (mon.get("latest_comparison") or {}).get("summary", {}),
                "incomplete_reasons": (mon.get("latest_comparison") or {}).get("incomplete_reasons", [])[:8],
            },
        })
        citations.append({"source": "monitoring_runs", "ref": "monitoring/runs/*/manifest.json + /api/monitor/comparisons/latest", "note": "Run manifests and latest comparison"})
        evidence.append({"source": "alerts", "label": "Persisted alert summary and recent records", "record": {"available": alerts.get("available"), "error": alerts.get("error"), "summary": alerts.get("summary", {}), "recent": (alerts.get("items") or [])[:5]}})
        citations.append({"source": "alerts", "ref": "monitoring/state/alerts.json", "note": "Persisted alert records only; no alert is inferred from incomplete comparisons"})

    # If still nothing useful, at least include overview
    if not evidence:
        for k in ["drivers_enriched", "risk"]:
            _add_source(sources_used, seen_sources, k)
        evidence.append({"source": "overview", "label": "Project dataset KPIs (Python-calculated from CSVs)", "record": ov.get("kpis", {})})
        citations.append({"source": "overview", "ref": "overview.kpis", "note": "Fallback summary context"})

    for source in sources_used:
        if not source.get("available"):
            detail = source.get("error") or "source is unavailable"
            warnings.append(f"{source.get('csv') or source.get('label')} is unavailable: {detail}.")
        elif source.get("row_count") == 0:
            warnings.append(f"{source.get('csv') or source.get('label')} is available but contains no records.")

    # Build compact context text for LLM
    context_lines: List[str] = []
    context_lines.append("DATA SOURCES (actual project CSVs):")
    for s in sources_used[:10]:
        context_lines.append(f"- {s['label']} | file={s['csv']} | rows={s['row_count']} | available={s['available']} | last_modified={s['last_modified']}")
    context_lines.append("")
    context_lines.append("PYTHON-CALCULATED EVIDENCE (authoritative):")
    for i, ev in enumerate(evidence[:MAX_EVIDENCE], start=1):
        context_lines.append(f"[E{i}] {ev['label']} (source={ev['source']})")
        rec = ev.get("record", {})
        context_lines.append(str(rec))
        # explicit key flags for reliable grounding/preservation checks
        flags = []
        for k in ["ConfirmedVulnerable", "HumanReviewRequired", "RiskCategory", "DriverLevelCVEAssessment", "BlocklistAssessment"]:
            if isinstance(rec, dict) and k in rec:
                flags.append(f"{k}: {rec.get(k)}")
        if flags:
            context_lines.append(" | ".join(flags))
    if warnings:
        context_lines.append("")
        context_lines.append("WARNINGS:")
        for w in warnings[:8]:
            context_lines.append(f"- {w}")
    context_lines.append("")
    context_lines.append("LIMITATIONS:")
    for l in limitations:
        context_lines.append(f"- {l}")

    return {
        "entities": entities,
        "intent": intent,
        "driver": selected_driver,
        "risk": selected_risk,
        "blocklist": selected_blocklist,
        "cves": selected_cves,
        "evidence_records": selected_evidence,
        "cve_lookup_rows": cve_rows,
        "sources_used": sources_used,
        "evidence": evidence[:MAX_EVIDENCE],
        "citations": citations[:40],
        "warnings": warnings,
        "limitations": limitations,
        "human_review_required": True,
        "context_text": "\n".join(context_lines)[:24000],
    }
