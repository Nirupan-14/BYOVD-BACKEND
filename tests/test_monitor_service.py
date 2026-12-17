from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.main import app
from app.services.monitor_service import MonitorService, MonitoringWorkerLock
from monitoring.config import MonitorConfig, StageDefinition


class FakeEngine:
    def __init__(self, config: MonitorConfig, behavior=None):
        self.config = config
        self.behavior = behavior or {}
        self.run_calls = 0
        self._lock = threading.Lock()

    def run_once(self, mode="once", stop_event=None):
        with self._lock:
            self.run_calls += 1
            n = self.run_calls
        b = self.behavior
        if b.get("sleep"):
            time.sleep(b["sleep"])
        if b.get("fail_on") and n in b["fail_on"]:
            raise RuntimeError("simulated worker failure")
        run_id = f"run_{n:03d}"
        run_dir = self.config.runs_dir / run_id
        (run_dir / "output").mkdir(parents=True, exist_ok=True)
        (run_dir / "logs").mkdir(parents=True, exist_ok=True)
        # isolated run output (never canonical)
        (run_dir / "output" / "drivers.csv").write_text("Name,SHA256\nTestDrv,abc\n", encoding="utf-8")
        (run_dir / "logs" / "stage.stdout.log").write_text("ok\n", encoding="utf-8")
        manifest = {
            "run_id": run_id,
            "mode": mode,
            "status": b.get("status", "success"),
            "created_at": "2026-01-01T00:00:00+00:00",
            "started_at": "2026-01-01T00:00:00+00:00",
            "ended_at": "2026-01-01T00:00:01+00:00",
            "duration_seconds": 1.0,
            "project_root": str(self.config.project_root),
            "platform": "linux",
            "run_dir": str(run_dir),
            "canonical_outputs_preserved": True,
            "nvd_cache_preserved": True,
            "summary": {"total": 1, "success": 1, "failed": 0, "timeout": 0, "skipped": 0, "pending": 0},
            "stages": [{"name": "microsoft_blocklist", "status": "success", "message": "ok"}],
        }
        (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (self.config.state_dir).mkdir(parents=True, exist_ok=True)
        (self.config.latest_run_file).write_text(json.dumps(manifest), encoding="utf-8")
        (self.config.latest_success_file).write_text(json.dumps(manifest), encoding="utf-8")
        return type("M", (), {
            "run_id": run_id,
            "error": None,
            "status": manifest["status"],
            "ended_at": manifest["ended_at"],
        })()


def make_service(tmp_path: Path, behavior=None):
    proj = tmp_path / "proj"
    proj.mkdir(parents=True, exist_ok=True)
    cfg = MonitorConfig(
        project_root=proj,
        runs_dir=proj / "monitoring" / "runs",
        state_dir=proj / "monitoring" / "state",
        latest_success_file=proj / "monitoring" / "state" / "latest_success.json",
        latest_run_file=proj / "monitoring" / "state" / "latest_run.json",
        lock_file=proj / "monitoring" / "state" / "monitor.lock",
        interval_seconds=1,
        stop_on_failure=True,
        python_executable=sys.executable,
        platform="linux",
        stages=[StageDefinition("microsoft_blocklist", proj / "fake.py")],
    )
    engine = FakeEngine(cfg, behavior=behavior)
    svc = MonitorService(config=cfg, engine=engine)
    return svc, engine, cfg


def test_status_start_stop(tmp_path: Path):
    svc, engine, _ = make_service(tmp_path, behavior={"sleep": 0.05})
    st = svc.status()
    assert st["state"] == "stopped"
    res = svc.start()
    assert res["ok"] is True
    assert svc.status()["state"] in {"running", "paused"}
    time.sleep(0.2)
    res2 = svc.stop()
    assert res2["ok"] is True
    assert svc.status()["state"] == "stopped"
    assert engine.run_calls >= 1


def test_worker_lock_prevents_duplicate_monitoring_services(tmp_path: Path):
    first, first_engine, config = make_service(tmp_path)
    second_engine = FakeEngine(config)
    second = MonitorService(config=config, engine=second_engine)

    assert first.start()["ok"] is True
    assert second.status()["worker_alive"] is True
    duplicate = second.start()
    assert duplicate["ok"] is False
    assert "another backend process" in duplicate["message"].lower()

    first.stop()
    restarted = second.start()
    assert restarted["ok"] is True
    time.sleep(0.1)
    second.stop()
    assert first_engine.run_calls >= 1
    assert second_engine.run_calls >= 1


def test_configured_autostart_is_windows_only(tmp_path: Path):
    service, engine, _ = make_service(tmp_path)
    service.config.autostart_enabled = True
    service.config.platform = "linux"

    result = service.start_if_configured()

    assert result["ok"] is False
    assert "windows" in result["message"].lower()
    assert engine.run_calls == 0

    service.config.platform = "win32"
    result = service.start_if_configured()
    assert result["ok"] is True
    service.stop()


def test_monitor_autostart_environment_defaults_and_override(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BYOVD_PROJECT_ROOT", str(tmp_path))
    monkeypatch.delenv("BYOVD_MONITOR_INTERVAL_SECONDS", raising=False)
    monkeypatch.delenv("BYOVD_MONITOR_AUTOSTART", raising=False)

    defaults = MonitorConfig.from_env()
    assert defaults.interval_seconds == 300
    assert defaults.autostart_enabled is False

    monkeypatch.setenv("BYOVD_MONITOR_AUTOSTART", "true")
    enabled = MonitorConfig.from_env()
    assert enabled.autostart_enabled is True
    assert enabled.interval_seconds == 300


def test_monitor_worker_recovers_after_run_exception(tmp_path: Path):
    service, engine, _ = make_service(tmp_path, behavior={"fail_on": {1}})
    service.start()
    deadline = time.monotonic() + 3
    status = service.status()
    while time.monotonic() < deadline:
        status = service.status()
        if engine.run_calls >= 2 and status["last_error"] is None:
            break
        time.sleep(0.05)

    service.stop()

    assert engine.run_calls >= 2
    assert status["last_error"] is None


def test_monitor_can_start_again_after_safe_stop(tmp_path: Path):
    service, engine, _ = make_service(tmp_path)
    service.start()
    deadline = time.monotonic() + 1
    while engine.run_calls < 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    service.stop()
    runs_before_restart = engine.run_calls

    assert service.start()["ok"] is True
    deadline = time.monotonic() + 1
    while engine.run_calls <= runs_before_restart and time.monotonic() < deadline:
        time.sleep(0.01)
    service.stop()

    assert engine.run_calls > runs_before_restart


def test_restart_is_rejected_while_previous_worker_is_stopping(tmp_path: Path):
    service, engine, _ = make_service(tmp_path, behavior={"sleep": 0.75})
    service.start()
    deadline = time.monotonic() + 2
    while engine.run_calls < 1 and time.monotonic() < deadline:
        time.sleep(0.01)

    stop_thread = threading.Thread(target=service.stop)
    stop_thread.start()
    # Wait until stop() has definitely entered its stopping phase (it holds the
    # scheduler in "stopping" while joining the worker, so this is stable even
    # under a loaded test runner).
    deadline = time.monotonic() + 2
    while service.status()["state"] != "stopping" and time.monotonic() < deadline:
        time.sleep(0.01)
    assert service.status()["state"] == "stopping"
    restart_result = service.start()
    stop_thread.join(timeout=5)

    assert restart_result["ok"] is False
    assert "still stopping" in restart_result["message"].lower()
    assert service.start()["ok"] is True
    service.stop()


def test_pause_resume(tmp_path: Path):
    svc, engine, _ = make_service(tmp_path, behavior={"sleep": 0.01})
    svc.start()
    p = svc.pause()
    assert p["ok"] is True
    assert svc.status()["state"] == "paused"
    r = svc.resume()
    assert r["ok"] is True
    assert svc.status()["state"] == "running"
    svc.stop()


def test_run_once_and_duplicate_prevention(tmp_path: Path):
    svc, engine, _ = make_service(tmp_path, behavior={"sleep": 0.2})
    r1 = svc.run_once()
    assert r1["ok"] is True
    assert svc.status()["monitoring_state"] == "RUNNING"
    r2 = svc.run_once()
    assert r2["ok"] is False
    assert "already running" in r2["message"].lower()
    time.sleep(0.35)
    st = svc.status()
    assert st["current_run_id"] is None
    assert engine.run_calls == 1


def test_stale_running_manifest_is_incomplete_not_an_active_scan(tmp_path: Path):
    service, _, config = make_service(tmp_path)
    run_id = "stale_run"
    run_dir = config.runs_dir / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": run_id,
        "status": "running",
        "started_at": "2026-12-10T20:55:31+00:00",
        "stages": [{"name": "metadata_collection", "status": "running"}],
    }), encoding="utf-8")

    run = service.get_run(run_id)
    summary = service.run_history_summary()

    assert run["status"] == "stale"
    assert run["monitoring_state"] == "STALE"
    assert summary["running"] == 0
    assert summary["stale"] == 1


def test_stale_lock_error_is_cleared_only_after_worker_and_pid_checks(tmp_path: Path, monkeypatch):
    from app.services import monitor_service as monitor_service_module

    service, _, config = make_service(tmp_path)
    config.lock_file.parent.mkdir(parents=True, exist_ok=True)
    config.lock_file.write_text(json.dumps({"pid": 987654321, "acquired_at": "old"}), encoding="utf-8")
    run_id = "stale_lock_run"
    run_dir = config.runs_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": run_id,
        "status": "running",
    }), encoding="utf-8")
    config.latest_run_file.write_text(json.dumps({"run_id": run_id, "status": "running"}), encoding="utf-8")
    (config.state_dir / "service_state.json").write_text(json.dumps({
        "state": "running",
        "last_error": "Another monitoring run is already active (lock exists).",
    }), encoding="utf-8")
    monkeypatch.setattr(monitor_service_module, "_pid_is_alive", lambda _pid: False)

    service._load_runtime_state()

    assert service.status()["worker_alive"] is False
    assert service.status()["monitoring_state"] == "STALE"
    assert service.status()["last_error"] is None
    assert config.lock_file.exists()


def test_scheduler_scan_and_worker_states_are_distinct(tmp_path: Path):
    svc, _, _ = make_service(tmp_path, behavior={"sleep": 0.2})
    result = svc.run_once()

    assert result["ok"] is True
    active = svc.status()
    assert active["scheduler_state"] == "stopped"
    assert active["scan_state"] == "running"
    assert active["worker_state"] == "running"
    assert svc.start()["ok"] is False
    assert svc.run_once()["ok"] is False

    svc.stop()
    final = svc.status()
    assert final["scheduler_state"] == "stopped"
    assert final["scan_state"] == "idle"
    assert final["worker_state"] == "idle"


def test_live_metadata_progress_and_run_history_summary(tmp_path: Path):
    svc, _, cfg = make_service(tmp_path)
    run_dir = cfg.runs_dir / "live_run"
    log_path = run_dir / "logs" / "metadata.stdout.log"
    log_path.parent.mkdir(parents=True)
    log_path.write_text(
        "2026-01-01 00:00:00 | INFO | [324/437] Processing driver: first.sys\n"
        "2026-01-01 00:00:01 | INFO | [325/437] Processing driver: second.sys\n",
        encoding="utf-8",
    )
    manifest = {
        "run_id": "live_run",
        "status": "running",
        "run_dir": str(run_dir),
        "stages": [{
            "name": "metadata_collection",
            "status": "running",
            "stdout_log": str(log_path),
        }],
    }
    run_dir.joinpath("manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    progress = svc._decorate_run(manifest)["progress"]
    assert progress["processed_drivers"] == 325
    assert progress["total_drivers"] == 437
    assert progress["stage_percent"] == 74
    assert progress["overall_percent"] == 74
    detail = svc.get_run("live_run")
    assert detail["status"] == "stale"
    assert detail["monitoring_state"] == "STALE"
    assert "progress" not in detail
    assert detail["stages"][0]["status"] == "stale"

    for run_id, status in (
        ("complete", "success"),
        ("failed", "failed"),
        ("partial", "partial"),
        ("running", "running"),
        ("incomplete", None),
    ):
        folder = cfg.runs_dir / run_id
        folder.mkdir(parents=True, exist_ok=True)
        if status:
            (folder / "manifest.json").write_text(json.dumps({"status": status}), encoding="utf-8")
    counts = svc.run_history_summary()
    assert counts == {
        "total": 6,
        "completed": 1,
        "failed": 1,
        "partial": 1,
        "running": 0,
        "stale": 2,
        "incomplete": 1,
    }


def test_manual_scan_stop_requests_cancellation(tmp_path: Path):
    svc, engine, _ = make_service(tmp_path, behavior={"sleep": 0.5})
    r1 = svc.run_once()
    assert r1["ok"] is True
    time.sleep(0.05)
    stop = svc.stop()
    assert stop["ok"] is True
    time.sleep(0.1)
    st = svc.status()
    assert st["current_run_id"] is None
    # engine still executed once; cancellation is cooperative via stop_event passed to engine
    assert engine.run_calls == 1


def test_scan_history_and_run_details(tmp_path: Path):
    svc, _, _ = make_service(tmp_path)
    svc.run_once()
    time.sleep(0.2)
    runs = svc.list_runs()
    assert len(runs) == 1
    detail = svc.get_run("run_001")
    assert detail["run_id"] == "run_001"
    assert detail["status"] == "success"


def test_missing_run_and_invalid_id(tmp_path: Path):
    svc, _, _ = make_service(tmp_path)
    assert svc.get_run("nope") is None
    assert svc.get_run("../bad") is None
    logs = svc.get_logs(run_id="nope")
    assert logs["found"] is False


def test_worker_failure_handling(tmp_path: Path):
    svc, engine, _ = make_service(tmp_path, behavior={"fail_on": {1}})
    res = svc.run_once()
    assert res["ok"] is True
    time.sleep(0.2)
    st = svc.status()
    assert "simulated worker failure" in (st["last_error"] or "")
    assert st["current_run_id"] is None
    assert engine.run_calls == 1


def test_config_update(tmp_path: Path):
    svc, _, _ = make_service(tmp_path)
    cfg = svc.get_config()
    assert cfg["interval_seconds"] == 1
    out = svc.update_config(interval_seconds=30)
    assert out["ok"] is True
    assert out["config"]["interval_seconds"] == 30
    try:
        svc.update_config(interval_seconds=1)
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_discovered_drivers_from_isolated_run(tmp_path: Path):
    svc, _, _ = make_service(tmp_path)
    svc.run_once()
    time.sleep(0.2)
    data = svc.newly_discovered_drivers(run_id="run_001")
    assert data["found"] is True
    assert data["total"] == 1
    assert data["rows"][0]["Name"] == "TestDrv"


def test_api_routes_with_mocked_service(tmp_path: Path, monkeypatch):
    svc, _, _ = make_service(tmp_path)
    import app.routes.monitor as monitor_route
    monkeypatch.setattr(monitor_route, "monitor_service", svc)

    client = TestClient(app)
    r = client.get("/api/monitor/status")
    assert r.status_code == 200
    assert r.json()["state"] == "stopped"

    r = client.get("/api/monitor/config")
    assert r.status_code == 200
    assert "stages" in r.json()

    r = client.put("/api/monitor/config", json={"interval_seconds": 15})
    assert r.status_code == 200
    assert r.json()["config"]["interval_seconds"] == 15

    r = client.post("/api/monitor/run")
    assert r.status_code == 200
    time.sleep(0.2)

    r = client.get("/api/monitor/runs")
    assert r.status_code == 200
    assert r.json()["total"] >= 1

    run_id = r.json()["items"][0]["run_id"]
    r = client.get(f"/api/monitor/runs/{run_id}")
    assert r.status_code == 200
    assert r.json()["found"] is True

    r = client.get(f"/api/monitor/logs?run_id={run_id}")
    assert r.status_code == 200
    assert r.json()["found"] is True

    r = client.get(f"/api/monitor/drivers?run_id={run_id}")
    assert r.status_code == 200
    assert r.json()["total"] == 1

    r = client.get("/api/monitor/runs/does-not-exist")
    assert r.status_code == 404

    r = client.post("/api/monitor/pause")
    assert r.status_code == 409  # not running

    r = client.post("/api/monitor/start")
    assert r.status_code == 200
    r = client.post("/api/monitor/pause")
    assert r.status_code == 200
    r = client.post("/api/monitor/resume")
    assert r.status_code == 200
    r = client.post("/api/monitor/stop")
    assert r.status_code == 200

    blocker = MonitoringWorkerLock(
        svc.config.worker_lock_file or (svc.config.state_dir / "monitor.worker.lock")
    )
    assert blocker.acquire() is True
    r = client.post("/api/monitor/start")
    assert r.status_code == 409
    blocker.release()


def test_pipeline_runs_alert_evaluation_after_successful_scan(tmp_path: Path):
    calls: list[tuple[str, str]] = []
    svc, _, _ = make_service(tmp_path, behavior={"sleep": 0.01})
    svc._alert_evaluator = lambda run_id, status: calls.append((run_id, status))

    assert svc.run_once()["ok"] is True
    deadline = time.monotonic() + 2
    while not calls and time.monotonic() < deadline:
        time.sleep(0.01)

    assert calls
    run_id, status = calls[0]
    assert status == "success"
    assert run_id.startswith("run_")


def test_pipeline_passes_failed_scan_status_to_alert_evaluation(tmp_path: Path):
    calls: list[tuple[str, str]] = []
    svc, _, _ = make_service(tmp_path, behavior={"status": "failed", "sleep": 0.01})
    svc._alert_evaluator = lambda run_id, status: calls.append((run_id, status))

    assert svc.run_once()["ok"] is True
    deadline = time.monotonic() + 2
    while not calls and time.monotonic() < deadline:
        time.sleep(0.01)

    assert calls
    assert calls[0][1] == "failed"
