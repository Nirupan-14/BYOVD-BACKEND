from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.config import CORS_ORIGINS, PROJECT_ROOT
from app.routes import ai, blocklist, cves, drivers, evidence, overview, reports, risk, data_status, monitor, comparisons, alerts, integrations, siem
try:
    from app.routes import agent
except Exception:  # optional during partial installs
    agent = None
from app.services.data_loader import store
from app.services.monitor_service import monitor_service
from app.services.dashboard_data_service import dashboard_data_service

from contextlib import asynccontextmanager


logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Restore persisted config without resuming stale worker state.
    monitor_service._load_runtime_state()
    startup = monitor_service.start_if_configured()
    if monitor_service.config.autostart_enabled and not startup.get("ok"):
        logger.error("Automatic monitoring startup was not started: %s", startup.get("message"))
    yield
    # Graceful shutdown: stop background monitoring thread if running.
    monitor_service.stop()


app = FastAPI(
    title="BYOVD Research Platform API",
    description="Read-only API serving BYOVD research CSV analysis outputs. Defensive research use only.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT"],
    allow_headers=["*"],
)


@app.middleware("http")
async def refresh_monitoring_dashboard_data(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        dashboard_data_service.refresh_if_changed()
    return await call_next(request)


@app.get("/api/health")
def health():
    statuses = store.status_list()
    return {
        "status": "ok",
        "project_root_name": PROJECT_ROOT.name,
        "sources_available": sum(1 for s in statuses if s["available"]),
        "sources_total": len(statuses),
    }


app.include_router(overview.router, prefix="/api", tags=["overview"])
app.include_router(drivers.router, prefix="/api", tags=["drivers"])
app.include_router(blocklist.router, prefix="/api", tags=["blocklist"])
app.include_router(cves.router, prefix="/api", tags=["cves"])
app.include_router(evidence.router, prefix="/api", tags=["evidence"])
app.include_router(risk.router, prefix="/api", tags=["risk"])
app.include_router(reports.router, prefix="/api", tags=["reports"])
app.include_router(data_status.router, prefix="/api", tags=["data"])
app.include_router(ai.router, prefix="/api", tags=["ai"])
app.include_router(monitor.router, prefix="/api", tags=["monitor"])
app.include_router(comparisons.router, prefix="/api", tags=["monitor"])
app.include_router(alerts.router, prefix="/api", tags=["alerts"])
app.include_router(integrations.router, prefix="/api", tags=["integrations"])
app.include_router(siem.router, prefix="/api", tags=["siem"])

if agent is not None:
    app.include_router(agent.router, prefix="/api", tags=["agent"])

