from __future__ import annotations

import httpx
from fastapi import APIRouter, HTTPException, Request
from pathlib import Path

from app.config import AI_TIMEOUT
from app.schemas.ai import AIChatRequest, AIInvestigateRequest, AIReportRequest, AIResponse, AIStatusResponse
from app.services.ai_context import build_evidence_context
from app.services.ai_data_retrieval import ai_data_retrieval
from app.services.ai_provider import AI_RATE_LIMIT_PER_MINUTE, generate_answer, provider_status, rate_limiter
from app.services.data_loader import is_missing_hash, norm_hash, store

router = APIRouter()


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _shape_response(ai: dict, ctx: dict) -> AIResponse:
    source_keys = {
        "drivers_enriched": "drivers_enriched",
        "blocklist_results": "blocklist",
        "blocklist": "blocklist",
        "nvd_results": "nvd",
        "cve_results": "nvd",
        "driver_risk_assessment": "risk",
        "risk": "risk",
        "cve_evidence_results": "cve_evidence",
        "driver_level_results": "driver_level",
        "validated_cve_results": "validated_cve",
        "applicability_results": "applicability",
        "excluded_keyword_noise": "excluded_candidates",
        "candidate_review": "non_driver",
        "monitoring_runs": None,
        "alerts": None,
    }
    traceable_evidence = []
    for item in ctx.get("evidence", []):
        record = item.get("record") or {}
        source_key = source_keys.get(item.get("source"))
        if item.get("source") == "cve_results":
            source_key = (
                "driver_level" if "DriverLevelAssessment" in record
                else "applicability" if "ApplicabilityStatus" in record
                else "validated_cve" if "ValidationStatus" in record
                else "nvd"
            )
        source_file = store.get(source_key).path.name if source_key else None
        source_last_modified = store.get(source_key).last_modified if source_key else None
        source_status = next(
            (source for source in ctx.get("sources_used", []) if source.get("source") == source_key or source.get("source") == item.get("source")),
            {},
        )
        if source_last_modified is None:
            source_last_modified = source_status.get("last_modified")
        if item.get("source") in {"overview", "cve_lookup"}:
            all_sources = ctx.get("sources_used", [])
            source_names = (
                set((record.get("source_files_checked") or []))
                if item.get("source") == "cve_lookup" and isinstance(record, dict)
                else set()
            )
            related_sources = [
                source for source in all_sources
                if not source_names or Path(str(source.get("csv") or "")).name in source_names
            ]
            if related_sources:
                source_file = ", ".join(dict.fromkeys(Path(str(source.get("csv") or "")).name for source in related_sources))
                source_last_modified = "; ".join(
                    f"{Path(str(source.get('csv') or '')).name}: {source.get('last_modified') or 'unavailable'}"
                    for source in related_sources
                )
                if isinstance(record, dict):
                    record["source_metadata"] = [
                        {
                            "source_file": Path(str(source.get("csv") or "")).name,
                            "available": source.get("available"),
                            "row_count": source.get("row_count"),
                            "last_modified": source.get("last_modified"),
                        }
                        for source in related_sources
                    ]
        if item.get("source") == "monitoring_runs":
            source_file = "manifest.json"
        elif item.get("source") == "alerts":
            source_file = "alerts.json"
        elif item.get("source") == "evidence_discrepancy":
            source_file = "driver_level_results.csv + driver_risk_assessment.csv"
            source_last_modified = "; ".join(
                f"{key}.csv: {store.get(store_key).last_modified or 'unavailable'}"
                for key, store_key in (("driver_level_results", "driver_level"), ("driver_risk_assessment", "risk"))
            )
        sha256 = norm_hash(record.get("SHA256") or record.get("DriverSHA256"))
        if is_missing_hash(sha256):
            sha256 = ""
        status_fields = (
            "AnalysisStatus",
            "ValidationStatus",
            "ApplicabilityStatus",
            "CandidateReviewStatus",
            "EvidenceAssessment",
            "DriverLevelAssessment",
            "DriverComponentAssessment",
            "RiskCategory",
        )
        assessment = next((str(record.get(key) or "").strip() for key in status_fields if str(record.get(key) or "").strip()), None)
        limitations = []
        if sha256 == "" and (record.get("Name") or record.get("DriverName")):
            limitations.append("SHA256 is unavailable; hash-based linkage cannot be verified.")
        if assessment and any(flag in assessment.upper() for flag in ("PRODUCT", "POTENTIAL", "REQUIRES_REVIEW", "DIFFERENT_COMPONENT", "SAME_COMPONENT")):
            limitations.append("Potential or product-level evidence does not establish driver-file vulnerability.")
        if "ConfirmedVulnerable" in record and str(record.get("ConfirmedVulnerable")).upper() != "YES":
            limitations.append("The source record does not confirm this driver as vulnerable.")
        traceable_evidence.append({
            **item,
            "source_file": source_file,
            "source_last_modified": source_last_modified,
            "driver_name": record.get("Name") or record.get("DriverName"),
            "sha256": sha256 or None,
            "cve_id": str(record.get("CVE_ID") or "").upper() or None,
            "assessment_status": assessment,
            "evidence_limitation": limitations,
            "human_review_required": bool(ctx.get("human_review_required", True)),
        })
    return AIResponse(
        answer=ai.get("answer", ""),
        evidence=traceable_evidence,
        citations=ctx.get("citations", []),
        driver=ctx.get("driver"),
        cves=ctx.get("cves") or ctx.get("cve_lookup_rows", []),
        risk=ctx.get("risk"),
        blocklist=ctx.get("blocklist"),
        limitations=ctx.get("limitations", []),
        warnings=ctx.get("warnings", []),
        human_review_required=bool(ctx.get("human_review_required", True)),
        provider=ai.get("provider", "groq"),
        model=ai.get("model", ""),
        mode=ai.get("mode", "chat"),
        grounded=any(source.get("available") for source in ctx.get("sources_used", [])),
    )


@router.get("/ai/status", response_model=AIStatusResponse)
def ai_status() -> AIStatusResponse:
    return AIStatusResponse(**provider_status())


@router.post("/ai/chat", response_model=AIResponse)
async def ai_chat(payload: AIChatRequest, request: Request) -> AIResponse:
    question = (payload.question or "").strip()
    if not question:
        raise HTTPException(status_code=400, detail="Question is required.")
    rate_limiter.check(_client_ip(request), max(1, AI_RATE_LIMIT_PER_MINUTE))
    history = [h.model_dump() for h in payload.history[-8:]]
    q = question
    if payload.alert_id:
        alert = ai_data_retrieval.stored_alert_by_id(payload.alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="Persisted alert was not found.")
        q = f"{question}\n\nUse the persisted alert record {payload.alert_id} as requested context."
    ctx = build_evidence_context(question=q, driver=payload.driver, sha256=payload.sha256, cve_id=payload.cve_id, history=history)
    if payload.alert_id and alert is not None:
        ctx["evidence"].append({"source": "alerts", "label": f"Persisted alert {payload.alert_id}", "record": alert})
        ctx["citations"].append({"source": "alerts.json", "ref": f"alert:{payload.alert_id}", "note": "Exact persisted alert record"})
        ctx["sources_used"].append({"key": "alerts", "label": "Persisted Alert Store", "csv": "alerts.json", "available": True, "row_count": 1})
        ctx["human_review_required"] = True
        ctx["context_text"] += f"\n\nPERSISTED ALERT RECORD (alerts.json):\n{alert}"
    async with httpx.AsyncClient(timeout=AI_TIMEOUT) as client:
        ai = await generate_answer(question=q, evidence_context=ctx, mode="chat", history=history, client=client)
    return _shape_response(ai, ctx)


@router.post("/ai/investigate", response_model=AIResponse)
async def ai_investigate(payload: AIInvestigateRequest, request: Request) -> AIResponse:
    if not (payload.driver or payload.sha256 or payload.cve_id):
        raise HTTPException(status_code=400, detail="driver, sha256, or cve_id is required.")
    question = (payload.question or "").strip() or (
        f"Investigate using available local evidence. Driver={payload.driver or ''} SHA256={payload.sha256 or ''} CVE={payload.cve_id or ''}. "
        "Explain driver metadata when available, blocklist status, CVE evidence stages, driver-level vs product-level distinction, risk assessment, and limitations."
    )
    rate_limiter.check(_client_ip(request), max(1, AI_RATE_LIMIT_PER_MINUTE))
    history = [h.model_dump() for h in payload.history[-8:]]
    ctx = build_evidence_context(question=question, driver=payload.driver, sha256=payload.sha256, cve_id=payload.cve_id, history=history)
    if (payload.driver or payload.sha256) and not ctx.get("driver") and not payload.cve_id:
        raise HTTPException(status_code=404, detail="Driver not found in local evidence.")
    if payload.cve_id and not ctx.get("cve_lookup_rows") and not ctx.get("driver"):
        raise HTTPException(status_code=404, detail="CVE not found in local evidence.")
    async with httpx.AsyncClient(timeout=AI_TIMEOUT) as client:
        ai = await generate_answer(question=question, evidence_context=ctx, mode="investigate", history=history, client=client)
    return _shape_response(ai, ctx)


@router.post("/ai/report", response_model=AIResponse)
async def ai_report(payload: AIReportRequest, request: Request) -> AIResponse:
    if not (payload.driver or payload.sha256 or payload.cve_id):
        raise HTTPException(status_code=400, detail="driver, sha256, or cve_id is required.")
    target = payload.driver or payload.sha256 or payload.cve_id or "target"
    question = (payload.question or "").strip() or (
        f"Generate a defensive BYOVD investigation report for {target}. "
        f"Report type: {payload.report_type}. "
        "Include: summary, evidence used, blocklist result, CVE/applicability evidence, "
        "driver-level vs product-level distinction, risk assessment, missing evidence, and human-review decision."
    )
    rate_limiter.check(_client_ip(request), max(1, AI_RATE_LIMIT_PER_MINUTE))
    history = [h.model_dump() for h in payload.history[-8:]]
    ctx = build_evidence_context(question=question, driver=payload.driver, sha256=payload.sha256, cve_id=payload.cve_id, history=history)
    if (payload.driver or payload.sha256) and not ctx.get("driver") and not ctx.get("cve_lookup_rows") and not payload.cve_id:
        raise HTTPException(status_code=404, detail="Requested driver/CVE not found in local evidence.")
    async with httpx.AsyncClient(timeout=AI_TIMEOUT) as client:
        ai = await generate_answer(question=question, evidence_context=ctx, mode="report", history=history, client=client)
    return _shape_response(ai, ctx)
