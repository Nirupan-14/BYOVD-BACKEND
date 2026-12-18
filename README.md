# BYOVD Backend (FastAPI)

Read-only API that serves existing BYOVD research CSV outputs to the dashboard. It never executes drivers, modifies system state, or modifies analysis CSVs.

## Requirements
- Python 3.12+
- Dependencies: `backend/requirements.txt` (FastAPI, Uvicorn, Pandas, Pydantic, ReportLab for PDF exports)

## Setup (macOS)
```bash
cd /path/to/BYOVD-BACKEND
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

## Setup (Windows PowerShell)
```powershell
cd C:\path\to\BYOVD-BACKEND
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Windows automatic monitoring at sign-in

The backend owns the only continuous monitoring loop. The Task Scheduler task starts the backend in the current user's interactive session; FastAPI starts monitoring from its lifespan only when `BYOVD_MONITOR_AUTOSTART=true`. The loop runs an immediate scan and then waits 300 seconds by default (`BYOVD_MONITOR_INTERVAL_SECONDS`). Monitoring stages do not call the backend API, so they do not depend on an HTTP readiness probe. Windows-only discovery stages remain gated by the pipeline.

From the repository root, create the Windows virtual environment and install dependencies if needed:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Install and start the per-user sign-in task (no administrator rights or credentials are embedded):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\Install-ByovdMonitoring.ps1
```

The task uses `.venv\Scripts\python.exe`, starts at user sign-in, ignores duplicate task instances, and retries backend process failures up to three times with a one-minute delay. Backend startup and monitoring logs are written under `monitoring\logs`; run outputs remain isolated under `monitoring\runs`. To start the backend at sign-in without starting the monitoring loop, install with `-DisableMonitoringAutostart`.

Request a safe stop and disable future automatic startup:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\Disable-ByovdMonitoring.ps1
```

The script requests `POST /api/monitor/stop`, waits for the current worker to exit, and disables the scheduled task without forcibly terminating an active scan. Add `-UnregisterTask` to remove the task instead. The dashboard's Monitoring page and `POST /api/monitor/stop` remain available for runtime control. `BYOVD_MONITOR_AUTOSTART` defaults to `false` outside the scheduled launcher, preserving macOS development behavior.

## Environment
- `BYOVD_PROJECT_ROOT` (optional): project root path. Defaults to the repo root inferred from `backend/`.
- `CORS_ORIGINS` (optional): comma-separated origins (default `http://localhost:3000,http://127.0.0.1:3000`).
- `BYOVD_METADATA_TIMEOUT_SECONDS` (optional): total timeout for the batched PowerShell metadata pass (default `900`).
- `BYOVD_CVE_EVIDENCE_CSV` (optional): override the CVE evidence verification CSV path.
- AI provider configuration is backend-only: set `AI_PROVIDER=groq`, `AI_MODEL`, and `AI_API_KEY` in `backend/.env`; no provider key is sent to the dashboard.

## Endpoints
- `GET /api/health`
- `GET /api/overview`
- `GET /api/integrations/edr/status` (provider configuration and last retrieval state; contains no credentials)
- `POST /api/integrations/edr/{defender|crowdstrike|sentinelone}/sync` (explicit, bounded, read-only provider retrieval and local correlation)
- `GET /api/integrations/siem/status`
- `POST /api/integrations/siem/forward` (forwards one existing alert only when SIEM delivery is explicitly enabled)
- `GET /api/integrations/siem/deliveries`
- `GET /api/ai/status` (provider readiness only; returns no API key)
- `POST /api/ai/chat` (grounds project questions in local CSV, monitoring, and persisted-alert evidence)
- `POST /api/ai/investigate` (accepts a driver name, SHA256, or CVE ID)
- `POST /api/ai/report` (evidence-grounded driver/CVE report)
- `GET /api/drivers` (device-local inventory; q,state,signature,company,page,page_size,sort_by,sort_dir)
- `GET /api/drivers/inventory` (complete device-local inventory, device identity, scan status, and counts)
- `POST /api/drivers/scan` (runs read-only Windows driver discovery and metadata collection)
- `POST /api/drivers/scan/cancel` (requests safe cancellation of the active device-local scan)
- `GET /api/drivers/inventory/export` (exports the device-local inventory)
- `GET /api/drivers/{driver_id}` (SHA256 preferred, name fallback)
- `GET /api/blocklist` (current device's latest blocklist analysis, with filtering and pagination)
- `GET /api/blocklist/summary`
- `POST /api/blocklist/analyze` (runs the existing read-only SHA256 analyzer against the latest successful local inventory scan)
- `GET /api/blocklist/runs` and `GET /api/blocklist/runs/{run_id}` (device-local analysis history and results)
- `GET /api/blocklist/export` (exports results only when they correspond to the current inventory scan)
- `GET /api/cves` and `GET /api/cves/summary` (current device's latest successful CVE analysis)
- `POST /api/cves/analyze` (runs NVD research and the existing validation stages against the latest local inventory)
- `GET /api/cves/runs` and `GET /api/cves/runs/{run_id}` (device-local CVE analysis history)
- `GET /api/cves/driver/{driver_id}` (driver-specific CVE evidence; SHA256 preferred, name fallback)
- `GET /api/cves/export` (exports only results fresh for the latest inventory scan)
- `GET /api/evidence` (includes driver-level/risk linkage mismatch detection)
- `GET /api/risk`
- `GET /api/reports/export?source=drivers|blocklist|cves|risk|evidence`
- `GET /api/reports/driver/{driver_id}`
- `GET /api/reports/types`, `POST /api/reports/generate`
- `POST /api/reports/export?format=csv|json|pdf` (report type and optional driver identifier in the JSON body)
- `GET /api/data-status`
- `GET /api/dashboard-snapshot` (lightweight selected-run/latest-run status for dashboard refresh checks)
- `POST /api/refresh` (reloads the latest complete monitoring snapshot, or canonical CSVs if none is available; read-only)

## Data sources
Reads existing CSVs under `driver-discovery/output/` and `vulnerability-analysis/*/output/`. Missing/malformed files are reported in `data-status`/warnings; no files are modified.

`data-status` and Overview report a `health_state` for each source: `AVAILABLE_WITH_RECORDS`, `AVAILABLE_EMPTY`, `MISSING`, `UNREADABLE`, `INVALID_FORMAT`, or `STALE`. Header-only CSVs remain available with zero records; empty files, malformed headers, and read errors are not converted to zero-record sources. A readable source older than 30 days is marked stale; its record count and availability remain visible. Duplicate source warnings are emitted once per physical file. Monitoring additionally reports `RUNNING`, `STOPPED`, `FAILED`, `STALE`, or `INCOMPLETE`.

Monitoring reports `RUNNING` only when a live worker and its matching run-lock owner are verified. A persisted `running` manifest without that owner is returned as `STALE`/incomplete, never as an active scan. Stale run locks are recovered only after their recorded PID is confirmed absent; live or unverifiable owners keep the lock protected.

The AI Assistant retrieves project evidence before calling the configured backend provider. NVD candidate rows, validation/applicability outputs, CVE evidence, driver-level assessments, retained candidates, and excluded candidates remain separately cited; source row counts are not treated as additive or as confirmed vulnerabilities. Driver lookups prefer SHA256 and disclose name-only fallback or conflicting evidence. Monitoring answers distinguish the latest run attempt from the latest completed scan. Provider calls are not made by automated tests.

Generated reports use the selected complete monitoring snapshot when available, otherwise the canonical research CSVs. Failed, partial, running, or schema-invalid monitoring outputs are not presented as completed analysis. Executive and CVE reports account separately for NVD, validation, applicability, candidate, excluded-candidate, evidence, and driver-level datasets. Each report identifies source row counts and last-modified timestamps; unavailable sources remain distinct from available empty sources. CSV, JSON, and PDF exports preserve report evidence and trace metadata, including source record fields in PDF appendices. Driver/risk evidence is joined by SHA256 when available, and a name-only fallback is disclosed. Missing alert stores and non-comparable scan histories are reported as unavailable rather than inferred.

When an isolated monitoring run is available, dashboard APIs use its outputs under `monitoring/runs/<run_id>/output/` only if the manifest reports success, all required stages succeeded on Windows, and the expected CSVs are readable and schema-valid. Failed, partial, incomparable, or incomplete runs do not replace the current dashboard snapshot. If there is no complete monitoring run, the dashboard continues to use the canonical research CSVs. The selected dashboard run and latest scan attempt are included in overview and data-status responses; monitoring history remains available through the monitoring API.

The Driver Inventory page is separate from those shared research snapshots. On Windows, `POST /api/drivers/scan` runs the existing CIM discovery and metadata collection scripts, writing each attempt under `monitoring/device-inventory/<device-id>/runs/`. File version and Authenticode metadata are retrieved in one PowerShell process per scan; SHA256 is streamed in Python. Per-file failures are recorded in the enriched CSV and attempt manifest while other drivers continue. Scan manifests include stage status, duration, and real processed/success/error counts. `POST /api/drivers/scan/cancel` stops the active stage and its child process tree; cancelled and failed attempts never replace the last successful inventory. The device ID is a hash of the local Windows installation identifier; only its hash, hostname, Windows version/build, and scan records are stored. Only that device's latest successful scan is served as inventory. On non-Windows backends, the Driver Inventory API reports that local Windows discovery is unavailable and returns no historical CSV records as live inventory.

The Microsoft Blocklist page analyzes only that device's latest successful inventory. Each analysis attempt, input snapshot, results, and history manifest is stored under `monitoring/device-inventory/<device-id>/blocklist/`; the canonical research CSVs and Microsoft policy XML are read-only inputs. A failed analysis is retained in history without replacing the latest successful analysis. Results are marked stale when their associated inventory scan is no longer the device's latest successful scan. A hash match indicates policy evidence only and does not establish that a driver is exploitable or currently vulnerable.

The NVD / CVE Analysis page likewise uses only the current device's latest successful inventory. Each run's inventory snapshot, intermediate validation outputs, logs, detailed results, driver search outcomes, and manifest are stored under `monitoring/device-inventory/<device-id>/cve-analysis/`. Coverage accounting version 2 stores one stable `<inventory_scan_id>:<row_index>` outcome for every inventory row, even when identities repeat, plus a separate status/source/result count for every term associated with that row. The mutually exclusive row outcomes reconcile to the inventory row count; metadata completeness and hash availability are separately reported attributes and may overlap those row outcomes. Failed attempts do not replace the latest successful run, and prior results are marked stale when a new inventory scan completes. Older manifests have no row-level outcomes and cannot be reconstructed from their identity-level totals; the dashboard labels their detailed coverage as unavailable until the analysis is rerun. NVD search-response and CVE-record caches are shared because they contain NVD source data keyed by search term or CVE ID; device-specific matches and results remain isolated. These existing caches have no automatic expiry, so cached NVD source data may not include later NVD updates. The NVD analyzer prioritizes cached terms and allows up to 120 unique search terms by default; `BYOVD_NVD_MAX_UNIQUE_SEARCH_TERMS` changes this limit, and `0` removes the term-count cap. Fresh NVD HTTP attempts, including retries, are separately capped at 60 per analysis by default; `BYOVD_NVD_MAX_NETWORK_REQUESTS` changes this bound, and `0` makes the run cache-only. The existing NVD rate limiting remains in force, so uncached searches may take time. Cache hits are successful searches but are not fresh NVD requests; per-term outcomes record whether results came from cache or NVD. Configure `NVD_API_KEY` only in the backend environment (for example `backend/.env`); it is never sent to the dashboard. CVE keyword, product, or component evidence is not a vulnerability confirmation, and the pipeline keeps `ConfirmedVulnerable` set to `NO`.

---

## Self-contained BYOVD-BACKEND (Render / standalone)

This repository is now self-contained for cloud deployment:

- `app/` — FastAPI application, routes, schemas, services.
- `monitoring/` — backend-owned monitoring configuration/engine package (no device runtime data is committed).
- `data/research/` — read-only canonical research CSV snapshots used when the research engine checkout is not mounted.
- `data/agent-ingest/` — runtime-only storage for results submitted by a Windows agent (gitignored).
- `tests/` — backend tests.

### Local startup (Mac/Linux; read-only cloud mode)

```bash
cd C:\path\to\BYOVD-BACKEND
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Render

- Build: `pip install -r requirements.txt`
- Start: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Python: 3.12

Required/minimum environment variables for Render:

- `APP_ENV=production`
- `CORS_ORIGINS=https://your-dashboard-domain`
- `AI_PROVIDER=disabled` (or configure `AI_API_KEY` only via Render env)
- `BYOVD_MONITOR_AUTOSTART=false`
- `BYOVD_LOCAL_ANALYSIS_ENABLED=false`
- `BYOVD_API_KEY=<strong random key>` (dashboard must send `X-BYOVD-API-KEY`; optional but recommended)
- `BYOVD_AGENT_TOKEN=<strong random token>` (needed for Windows-agent ingestion)

### Windows agent boundary

The hosted backend must never run Windows driver discovery or metadata collection. On a trusted Windows machine, run the BYOVD-Research engine locally and POST sanitized results to:

- `POST /api/agent/ingest/inventory` — header `X-BYOVD-AGENT-TOKEN`, body `{device, scan, drivers, warnings, errors}`.
- `POST /api/agent/ingest/analysis` — header `X-BYOVD-AGENT-TOKEN`, body `{device, analysis_kind, run, result}`.
- `GET /api/agent/status` — header `X-BYOVD-AGENT-TOKEN`.

Agent data is stored under `data/agent-ingest/` in the backend and is gitignored.
