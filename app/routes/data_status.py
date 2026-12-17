from fastapi import APIRouter
from app.config import PROJECT_ROOT
from app.services.data_loader import store
from app.services.dashboard_data_service import dashboard_data_service
from app.services.analytics import get_evidence_mismatches
from app.schemas.response_models import DashboardSnapshotResponse, DataStatusResponse, RefreshResponse

router = APIRouter()


@router.get("/dashboard-snapshot", response_model=DashboardSnapshotResponse)
def dashboard_snapshot():
    return dashboard_data_service.status()


@router.get("/data-status", response_model=DataStatusResponse)
def data_status():
    monitoring = dashboard_data_service.status()
    warnings = store.warnings()
    for m in get_evidence_mismatches():
        warnings.append({
            "level": "warning",
            "code": "EVIDENCE_LINK_MISMATCH",
            "message": m["issue"] + " Dashboard displays linked evidence by SHA256/name (read-only overlay); regenerate risk assessment to persist the fix in CSV.",
            "context": {"driver": m["driver_name"], "sha256": m["driver_sha256"], "driver_level_cve_ids": m.get("driver_level_cve_ids", []), "risk_cve_ids": m.get("risk_cve_ids", [])},
        })
    return {
        "project_root": str(PROJECT_ROOT),
        "last_refreshed": store.last_refreshed,
        "sources": store.status_list(),
        "monitoring_run": monitoring["dashboard_run"],
        "latest_monitoring_run": monitoring["latest_run"],
        "dashboard_data_source": monitoring["source"],
        "dashboard_data_message": monitoring["message"],
        "warnings": warnings,
    }


@router.post("/refresh", response_model=RefreshResponse)
def refresh():
    monitoring = dashboard_data_service.refresh()
    return {
        "project_root": str(PROJECT_ROOT),
        "refreshed": True,
        "last_refreshed": store.last_refreshed,
        "sources": store.status_list(),
        "monitoring_run": monitoring["dashboard_run"],
        "latest_monitoring_run": monitoring["latest_run"],
        "dashboard_data_source": monitoring["source"],
        "dashboard_data_message": monitoring["message"],
    }
