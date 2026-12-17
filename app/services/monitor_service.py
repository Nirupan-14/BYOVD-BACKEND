from __future__ import annotations

import json
import errno
import logging
import os
import platform as platform_module
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from monitoring.config import MonitorConfig
from monitoring.monitor_engine import MonitorEngine, RunLockError, _pid_is_alive, run_lock_is_active
from app.services.local_analysis import local_analysis_available


logger = logging.getLogger(__name__)
_DRIVER_PROGRESS = re.compile(r"\[(\d+)\s*/\s*(\d+)\]")
_HELD_WORKER_LOCKS: set[str] = set()
_HELD_WORKER_LOCKS_GUARD = threading.RLock()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class MonitoringWorkerLock:
    """Cross-process lock ensuring that only one continuous monitoring loop runs."""

    def __init__(self, path: Path):
        self.path = path
        self.owner_path = path.with_name(f"{path.name}.owner.json")
        self._fd: Optional[int] = None
        self._owner_pid: Optional[int] = None
        self._owner_token: Optional[str] = None

    def acquire(self) -> bool:
        if self._fd is not None:
            return True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if os.name == "nt":
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            # msvcrt.locking raises PermissionError (errno 13 / EACCES) when the
            # byte range is already locked, including by another handle in this
            # process. Windows may also surface ERROR_LOCK_VIOLATION (33) or
            # ERROR_SHARING_VIOLATION (32). Treat all of these as "lock busy".
            conflict_errnos = {errno.EAGAIN, errno.EDEADLK, errno.EACCES}
            if hasattr(errno, "EWOULDBLOCK"):
                conflict_errnos.add(errno.EWOULDBLOCK)
            winerror = getattr(exc, "winerror", None)
            if exc.errno in conflict_errnos or winerror in {32, 33}:
                return False
            raise
        self._fd = fd
        self._owner_pid = os.getpid()
        self._owner_token = uuid.uuid4().hex
        try:
            self.owner_path.write_text(
                json.dumps({
                    "pid": self._owner_pid,
                    "acquired_at": _utc_now(),
                    "token": self._owner_token,
                }),
                encoding="utf-8",
            )
        except OSError:
            self.release()
            raise
        with _HELD_WORKER_LOCKS_GUARD:
            _HELD_WORKER_LOCKS.add(os.path.normcase(os.path.abspath(str(self.path))))
        return True

    @property
    def owner_pid(self) -> Optional[int]:
        if self._owner_pid is not None:
            return self._owner_pid
        try:
            data = json.loads(self.owner_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
        pid = data.get("pid") if isinstance(data, dict) else None
        return pid if isinstance(pid, int) and pid > 0 else None

    def is_locked(self) -> bool:
        if self._fd is not None:
            return True
        path_key = os.path.normcase(os.path.abspath(str(self.path)))
        with _HELD_WORKER_LOCKS_GUARD:
            if path_key in _HELD_WORKER_LOCKS:
                return True
        if not self.path.exists():
            return False
        try:
            fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            return True
        try:
            if os.name == "nt":
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            return (
                exc.errno in {errno.EAGAIN, errno.EDEADLK, errno.EACCES, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)}
                or getattr(exc, "winerror", None) in {32, 33}
            )
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        return False

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        self._owner_pid = None
        owner_token = self._owner_token
        self._owner_token = None
        if fd is None:
            return
        with _HELD_WORKER_LOCKS_GUARD:
            _HELD_WORKER_LOCKS.discard(os.path.normcase(os.path.abspath(str(self.path))))
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
            if owner_token is not None:
                try:
                    data = json.loads(self.owner_path.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("token") == owner_token:
                        self.owner_path.unlink(missing_ok=True)
                except (OSError, UnicodeError, json.JSONDecodeError):
                    pass


class MonitorService:
    """Backend control plane for the monitoring engine.

    Runs scans in a background thread and reads manifests from isolated run dirs.
    Never overwrites canonical CSVs and never runs driver remediation actions.
    """

    def __init__(
        self,
        config: Optional[MonitorConfig] = None,
        engine: Optional[MonitorEngine] = None,
        alert_evaluator: Optional[Callable[[str, str], Any]] = None,
    ):
        self.config = config or MonitorConfig.from_env()
        self.engine = engine or MonitorEngine(config=self.config)
        self._alert_evaluator = alert_evaluator
        self._alert_service: Any = None
        self._lock = threading.RLock()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()  # set = paused
        self._scheduler_state = "stopped"
        self._scan_state = "idle"
        self._scan_stop_requested = False
        self._scan_owner: Optional[str] = None
        self._last_error: Optional[str] = None
        self._current_run_id: Optional[str] = None
        self._last_run_id: Optional[str] = None
        self._started_at: Optional[str] = None
        self._last_completed_at: Optional[str] = None
        self._runs_started = 0
        self._active_run_stop_event: Optional[threading.Event] = None
        self._active_run_thread: Optional[threading.Thread] = None
        self._stop_in_progress = False
        self._alert_evaluation_state = "idle"
        self._alert_evaluation_message: Optional[str] = None
        self._alert_evaluation_updated_at: Optional[str] = None
        self._worker_lock = MonitoringWorkerLock(
            self.config.worker_lock_file or (self.config.state_dir / "monitor.worker.lock")
        )
        self.config.ensure_dirs()

    # ---------------- state helpers ----------------
    def _is_thread_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _is_manual_run_alive(self) -> bool:
        return bool(self._active_run_thread and self._active_run_thread.is_alive())

    def _worker_state(self) -> str:
        if self._scheduler_state == "stopping" and self._is_thread_alive():
            return "stopping"
        if self._scan_state == "stopping" and (self._is_thread_alive() or self._is_manual_run_alive()):
            return "stopping"
        if self._is_thread_alive() or self._is_manual_run_alive():
            return "running"
        return "idle"

    def _external_worker_alive(self) -> bool:
        if self._worker_lock._fd is not None:
            return False
        if not self._worker_lock.is_locked():
            return False
        pid = self._worker_lock.owner_pid
        return pid is not None and _pid_is_alive(pid) is True

    def is_run_active(self, run_id: str) -> bool:
        if not run_id:
            return False
        with self._lock:
            local_worker_alive = self._is_thread_alive() or self._is_manual_run_alive()
            if local_worker_alive and self._scan_state in {"running", "stopping"}:
                if self._current_run_id == run_id:
                    return True
                if self._current_run_id == "pending":
                    try:
                        latest = json.loads(self.config.latest_run_file.read_text(encoding="utf-8"))
                    except (OSError, UnicodeError, json.JSONDecodeError):
                        latest = {}
                    if isinstance(latest, dict) and latest.get("run_id") == run_id:
                        return True
            if not self._external_worker_alive():
                return False
            return run_lock_is_active(
                self.config.lock_file,
                run_id,
                expected_pid=self._worker_lock.owner_pid,
            )

    @staticmethod
    def _run_health_state(status: str, active: bool = False) -> str:
        normalized = status.lower()
        if active:
            return "RUNNING"
        if normalized == "running":
            return "STALE"
        if normalized == "stale":
            return "STALE"
        if normalized in {"success", "completed"}:
            return "STOPPED"
        if normalized in {"failed", "error", "timeout"}:
            return "FAILED"
        return "INCOMPLETE"

    def _normalize_run_status(self, manifest: Dict[str, Any]) -> Dict[str, Any]:
        run = dict(manifest)
        raw_status = str(run.get("status", "") or "").lower()
        active = raw_status == "running" and self.is_run_active(str(run.get("run_id") or ""))
        run["monitoring_state"] = self._run_health_state(raw_status, active)
        if raw_status == "running" and not active:
            run["status"] = "stale"
            run.pop("progress", None)
            stages = run.get("stages")
            if isinstance(stages, list):
                for stage in stages:
                    if isinstance(stage, dict):
                        stage_status = str(stage.get("status", "")).lower()
                        if stage_status == "running":
                            stage["status"] = "stale"
                        elif stage_status == "pending":
                            stage["status"] = "incomplete"
            run["error"] = run.get("error") or "Previous scan incomplete; no verified live worker owns this run."
        return run

    def _driver_progress(self, log_path: Optional[str]) -> Optional[Dict[str, int]]:
        if not log_path:
            return None
        path = Path(log_path)
        if not path.is_file():
            return None
        try:
            with path.open("rb") as log_file:
                log_file.seek(0, os.SEEK_END)
                size = log_file.tell()
                log_file.seek(max(0, size - 65536), os.SEEK_SET)
                text = log_file.read().decode("utf-8", errors="replace")
        except OSError as exc:
            logger.warning("Unable to read live progress log %s: %s", path, exc)
            return None
        for line in reversed(text.splitlines()):
            match = _DRIVER_PROGRESS.search(line)
            if not match:
                continue
            processed, total = (int(value) for value in match.groups())
            if total > 0 and 0 <= processed <= total:
                return {"processed": processed, "total": total}
        return None

    def _decorate_run(self, manifest: Dict[str, Any]) -> Dict[str, Any]:
        run = dict(manifest)
        raw_stages = run.get("stages")
        stages = [dict(stage) for stage in raw_stages if isinstance(stage, dict)] if isinstance(raw_stages, list) else []
        terminal_statuses = {"success", "failed", "timeout", "skipped"}
        completed = sum(str(stage.get("status", "")).lower() in terminal_statuses for stage in stages)
        running_stage = next(
            (stage for stage in stages if str(stage.get("status", "")).lower() == "running"),
            None,
        )
        current_progress = None
        current_percent = 0
        if running_stage:
            current_progress = self._driver_progress(running_stage.get("stdout_log"))
            if current_progress:
                current_percent = round(100 * current_progress["processed"] / current_progress["total"])
        total_stages = len(stages)
        overall_percent = round(
            100 * (completed + current_percent / 100) / total_stages
        ) if total_stages else 0
        run["stages"] = stages
        run["progress"] = {
            "stage": running_stage.get("name") if running_stage else None,
            "stage_percent": current_percent,
            "processed_drivers": current_progress["processed"] if current_progress else None,
            "total_drivers": current_progress["total"] if current_progress else None,
            "overall_percent": min(100, overall_percent),
            "completed_stages": completed,
            "total_stages": total_stages,
        }
        return run

    def _set_last_run_from_disk(self) -> None:
        p = self.config.latest_run_file
        if not p.exists():
            return
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            rid = data.get("run_id")
            if isinstance(rid, str) and rid:
                self._last_run_id = rid
        except Exception:
            return

    def _save_runtime_state(self) -> None:
        state = {
            "state": self._scheduler_state,
            "scheduler_state": self._scheduler_state,
            "interval_seconds": self.config.interval_seconds,
            "last_error": self._last_error,
            "current_run_id": self._current_run_id,
            "last_run_id": self._last_run_id,
            "started_at": self._started_at,
            "last_completed_at": self._last_completed_at,
            "updated_at": _utc_now(),
        }
        path = self.config.state_dir / "service_state.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(path)

    def _load_runtime_state(self) -> None:
        path = self.config.state_dir / "service_state.json"
        if not path.exists():
            self._set_last_run_from_disk()
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            self._set_last_run_from_disk()
            return
        # Only restore safe config/last-known metadata; never auto-resume a worker thread.
        interval = data.get("interval_seconds")
        if isinstance(interval, int) and interval >= 10:
            self.config.interval_seconds = interval
        for k in ["last_error", "current_run_id", "last_run_id", "started_at", "last_completed_at"]:
            v = data.get(k)
            if isinstance(v, str) or v is None:
                setattr(self, f"_{k}" if k != "last_error" else "_last_error", v)
        self._set_last_run_from_disk()
        self._scheduler_state = "stopped"
        self._scan_state = "idle"
        self._scan_stop_requested = False
        self._scan_owner = None
        self._current_run_id = None
        self._pause_event.clear()
        self._stop_event.clear()
        self._clear_stale_run_lock_error()

    def _clear_stale_run_lock_error(self) -> None:
        if not self._last_error or "lock" not in self._last_error.lower():
            return
        if self._worker_lock.is_locked():
            return
        try:
            data = json.loads(self.config.lock_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self._last_error = None
            return
        except (OSError, UnicodeError, json.JSONDecodeError):
            return
        pid = data.get("pid") if isinstance(data, dict) else None
        if isinstance(pid, int) and _pid_is_alive(pid) is False:
            self._last_error = None

    # ---------------- alert evaluation ----------------
    def _default_alert_service(self):
        if self._alert_service is not None:
            return self._alert_service
        from app.services import alert_service as alert_module

        singleton = getattr(alert_module, "alert_service", None)
        if (
            singleton is not None
            and Path(getattr(singleton.config, "project_root", "")) == Path(self.config.project_root)
            and Path(getattr(singleton.config, "runs_dir", "")) == Path(self.config.runs_dir)
        ):
            # Share the API singleton so alert reads/writes use one lock.
            self._alert_service = singleton
        else:
            self._alert_service = alert_module.AlertService(config=self.config)
        return self._alert_service

    def _evaluate_alerts_after_run(self, manifest: Any) -> None:
        """Run the pipeline's final alert-evaluation step for a finished scan.

        Evaluation only runs against the scan that just finished. Failed scans
        raise an operational alert; successful scans refresh evidence-based
        alerts, and the target-run guard prevents stale comparisons from being
        attached to the new inventory scan. Incomplete evidence is recorded as
        UNKNOWN/unavailable rather than "clean".
        """
        run_id = str(getattr(manifest, "run_id", "") or "")
        status = str(getattr(manifest, "status", "") or "").lower()
        if not run_id:
            return
        with self._lock:
            self._alert_evaluation_state = "running"
            self._alert_evaluation_message = f"Evaluating alerts for {run_id}."
            self._alert_evaluation_updated_at = _utc_now()
        try:
            if self._alert_evaluator is not None:
                self._alert_evaluator(run_id, status)
                message = f"Alert evaluation dispatched for {run_id}."
            else:
                service = self._default_alert_service()
                if status in {"success", "completed"}:
                    result = service.refresh_from_latest_comparison(
                        force=True, expected_target_run_id=run_id
                    )
                    if result.get("ok"):
                        message = (
                            f"Alert evaluation completed: {int(result.get('generated') or 0)} "
                            "generated/updated."
                        )
                    else:
                        reasons = [
                            str(r) for r in (result.get("incomplete_reasons") or []) if str(r)
                        ]
                        comparison_status = str(result.get("comparison_status") or "").lower()
                        if reasons and comparison_status:
                            service.record_evidence_unavailable(run_id=run_id, reasons=reasons)
                            message = (
                                "Alert evaluation recorded unavailable/stale evidence "
                                f"({comparison_status}); affected findings are UNKNOWN."
                            )
                        else:
                            message = str(result.get("message") or "No comparable baseline; alerts unchanged.")
                elif status in {"failed", "timeout"}:
                    service.record_scan_failure(
                        run_id=run_id,
                        error=str(getattr(manifest, "error", "") or ""),
                        platform=str(getattr(manifest, "platform", "") or ""),
                    )
                    message = "Alert evaluation recorded a failed scan (operational alert)."
                else:
                    message = f"No evidence alert evaluation for scan status '{status or 'unknown'}'."
            with self._lock:
                self._alert_evaluation_state = "success"
                self._alert_evaluation_message = message
                self._alert_evaluation_updated_at = _utc_now()
        except Exception as exc:  # noqa: BLE001
            # Alert evaluation must never turn a completed scan into a failure.
            logger.exception("Alert evaluation failed for run %s.", run_id)
            with self._lock:
                self._alert_evaluation_state = "failed"
                self._alert_evaluation_message = f"{exc.__class__.__name__}: {exc}"
                self._alert_evaluation_updated_at = _utc_now()

    # ---------------- worker ----------------
    def _run_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                if self._pause_event.is_set():
                    self._stop_event.wait(0.5)
                    continue
                with self._lock:
                    self._runs_started += 1
                    self._scan_state = "running"
                    self._scan_stop_requested = False
                    self._scan_owner = "continuous"
                    self._current_run_id = "pending"
                    self._save_runtime_state()
                try:
                    manifest = self.engine.run_once(mode="continuous", stop_event=self._stop_event)
                    self._evaluate_alerts_after_run(manifest)
                    with self._lock:
                        self._last_run_id = manifest.run_id
                        self._current_run_id = None
                        self._last_completed_at = manifest.ended_at or _utc_now()
                        self._last_error = manifest.error
                        self._scan_state = "idle"
                        self._scan_stop_requested = False
                        self._scan_owner = None
                        self._save_runtime_state()
                except RunLockError as e:
                    # Another run is active (e.g. manual run-once). Do not overlap; wait and retry.
                    with self._lock:
                        self._last_error = str(e)
                        self._last_completed_at = _utc_now()
                        self._current_run_id = None
                        self._scan_state = "idle"
                        self._scan_stop_requested = False
                        self._scan_owner = None
                        self._save_runtime_state()
                except Exception as e:  # noqa: BLE001
                    logger.exception("Monitoring run failed.")
                    with self._lock:
                        self._last_error = f"{e.__class__.__name__}: {e}"
                        self._last_completed_at = _utc_now()
                        self._current_run_id = None
                        self._scan_state = "idle"
                        self._scan_stop_requested = False
                        self._scan_owner = None
                        self._save_runtime_state()

                if self._stop_event.is_set():
                    break
                # interval wait with pause/stop responsiveness
                remaining = max(1, int(self.config.interval_seconds))
                while remaining > 0 and not self._stop_event.is_set():
                    if self._pause_event.is_set():
                        break
                    step = min(1.0, remaining)
                    self._stop_event.wait(step)
                    remaining -= step
        finally:
            try:
                with self._lock:
                    self._scheduler_state = "stopped"
                    if self._scan_owner == "continuous":
                        self._scan_state = "idle"
                        self._scan_stop_requested = False
                        self._scan_owner = None
                        self._current_run_id = None
                    self._save_runtime_state()
            finally:
                self._worker_lock.release()

    def _start_thread(self) -> None:
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="byovd-monitor", daemon=True)
        self._thread.start()

    # ---------------- public API ----------------
    def status(self) -> Dict[str, Any]:
        with self._lock:
            scheduler_alive = self._is_thread_alive()
            manual_run_alive = self._is_manual_run_alive()
            external_worker_alive = self._external_worker_alive()
            if not scheduler_alive and self._scheduler_state in {"running", "paused", "stopping"}:
                self._scheduler_state = "stopped"
            if not scheduler_alive and not manual_run_alive and self._scan_state != "idle":
                self._scan_state = "idle"
                self._scan_stop_requested = False
                self._scan_owner = None
                self._current_run_id = None
            self._set_last_run_from_disk()
            # If a run is active, surface the real run_id from latest_run.json for live progress.
            if self._current_run_id in {None, "pending"} and self._scan_state in {"running", "stopping"}:
                active = scheduler_alive or manual_run_alive
                if active:
                    p = self.config.latest_run_file
                    if p.exists():
                        try:
                            data = json.loads(p.read_text(encoding="utf-8"))
                            rid = data.get("run_id")
                            status = str(data.get("status") or "").lower()
                            if isinstance(rid, str) and rid and status == "running":
                                self._current_run_id = rid
                        except Exception:
                            pass
            worker_alive = scheduler_alive or manual_run_alive or external_worker_alive
            latest = self.get_run(self._last_run_id) if self._last_run_id else None
            latest_manifest_status = str((latest or {}).get("status") or "").lower()
            monitoring_state = (
                self._run_health_state(latest_manifest_status, active=worker_alive)
                if self._last_run_id
                else "RUNNING" if worker_alive else "STOPPED"
            )
            return {
                "state": self._scheduler_state,
                "scheduler_state": self._scheduler_state,
                "scan_state": self._scan_state,
                "worker_state": "running" if worker_alive else self._worker_state(),
                "worker_alive": worker_alive,
                "monitoring_state": monitoring_state,
                "scan_stop_requested": self._scan_stop_requested,
                "runs_started": self._runs_started,
                "interval_seconds": self.config.interval_seconds,
                "current_run_id": self._current_run_id,
                "last_run_id": self._last_run_id,
                "last_error": self._last_error,
                "started_at": self._started_at,
                "last_completed_at": self._last_completed_at,
                "runs_dir": str(self.config.runs_dir),
                "canonical_outputs_preserved": True,
                "nvd_cache_preserved": True,
                "platform": self.config.platform,
                "device_name": platform_module.node() or "unknown",
                "os_name": platform_module.system() or "unknown",
                "os_version": platform_module.version() or platform_module.release() or "unknown",
                "alert_evaluation_state": self._alert_evaluation_state,
                "alert_evaluation_message": self._alert_evaluation_message,
                "alert_evaluation_updated_at": self._alert_evaluation_updated_at,
            }

    def _local_execution_issue(self) -> str | None:
        # Prevent cloud/partial deployments from running local research-engine stages.
        # On Windows, allow the engine to report missing-script failures per stage.
        from app.config import APP_ENV
        if APP_ENV not in {"production", "staging", "cloud"}:
            return None
        missing = [s.name for s in self.config.stages if not Path(s.script).exists()]
        if missing:
            return "Monitoring pipeline scripts are unavailable on this host. Use a Windows agent to run scans and submit results."
        return None

    def start(self) -> Dict[str, Any]:
        with self._lock:
            issue = self._local_execution_issue()
            if issue:
                return {"ok": False, "message": issue, **self.status()}
            if self._stop_in_progress:
                return {"ok": False, "message": "Monitoring is still stopping; retry after the worker exits.", **self.status()}
            if self._is_thread_alive():
                if self._scheduler_state in {"running", "paused"}:
                    return {"ok": True, "message": "Monitoring already running.", **self.status()}
                return {"ok": False, "message": "Monitoring is still stopping; retry after the worker exits.", **self.status()}
            if self._is_manual_run_alive() or self._scan_state in {"running", "stopping"}:
                return {"ok": False, "message": "A scan is active; monitoring cannot start until it finishes.", **self.status()}
            if not self._worker_lock.acquire():
                self._last_error = "Another backend process already owns the monitoring worker lock."
                logger.warning(self._last_error)
                return {"ok": False, "message": self._last_error, **self.status()}
            self._pause_event.clear()
            self._scheduler_state = "running"
            self._started_at = _utc_now()
            self._last_error = None
            try:
                self._save_runtime_state()
                self._start_thread()
            except Exception:
                self._scheduler_state = "stopped"
                self._worker_lock.release()
                self._save_runtime_state()
                raise
            return {"ok": True, "message": "Monitoring started.", **self.status()}

    def start_if_configured(self) -> Dict[str, Any]:
        if not self.config.autostart_enabled:
            return {"ok": False, "message": "Automatic monitoring startup is disabled.", **self.status()}
        if self.config.platform != "win32":
            message = "Automatic monitoring startup is only supported on Windows."
            logger.warning(message)
            return {"ok": False, "message": message, **self.status()}
        issue = self._local_execution_issue()
        if issue:
            logger.warning("Automatic monitoring startup blocked: %s", issue)
            return {"ok": False, "message": issue, **self.status()}
        return self.start()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            scheduler_thread = self._thread
            manual_thread = self._active_run_thread
            if not (
                (scheduler_thread and scheduler_thread.is_alive())
                or (manual_thread and manual_thread.is_alive())
            ):
                self._scheduler_state = "stopped"
                self._scan_state = "idle"
                self._scan_stop_requested = False
                self._scan_owner = None
                self._current_run_id = None
                self._stop_in_progress = False
                self._save_runtime_state()
                return {"ok": True, "message": "Monitoring and scans are already stopped.", **self.status()}
            self._stop_in_progress = True
            self._stop_event.set()
            self._pause_event.clear()
            t = scheduler_thread
            run_t = manual_thread
            run_stop = self._active_run_stop_event
            if run_stop is not None:
                run_stop.set()
            if t and t.is_alive():
                self._scheduler_state = "stopping"
            if self._scan_state == "running":
                self._scan_state = "stopping"
                self._scan_stop_requested = True
            self._save_runtime_state()
        if t and t.is_alive():
            t.join(timeout=5)
        if run_t and run_t.is_alive():
            run_t.join(timeout=5)
        with self._lock:
            self._stop_in_progress = False
            if not self._is_thread_alive():
                self._scheduler_state = "stopped"
            if not self._is_thread_alive() and not self._is_manual_run_alive():
                self._scan_state = "idle"
                self._scan_stop_requested = False
                self._scan_owner = None
                self._current_run_id = None
            self._save_runtime_state()
            still_active = self._is_thread_alive() or self._is_manual_run_alive()
            message = (
                "Stop requested; the active stage will finish before the worker exits."
                if still_active
                else "Monitoring and scans stopped."
            )
            return {"ok": True, "message": message, **self.status()}

    def pause(self) -> Dict[str, Any]:
        with self._lock:
            if not self._is_thread_alive():
                self._scheduler_state = "stopped"
                return {"ok": False, "message": "Monitoring is not running.", **self.status()}
            if self._scheduler_state == "stopping":
                return {"ok": False, "message": "Monitoring is stopping and cannot be paused.", **self.status()}
            self._pause_event.set()
            self._scheduler_state = "paused"
            self._save_runtime_state()
            return {"ok": True, "message": "Monitoring paused.", **self.status()}

    def resume(self) -> Dict[str, Any]:
        with self._lock:
            if not self._is_thread_alive():
                return {"ok": False, "message": "Monitoring is not running.", **self.status()}
            if self._scheduler_state == "stopping":
                return {"ok": False, "message": "Monitoring is stopping and cannot be resumed.", **self.status()}
            self._pause_event.clear()
            self._scheduler_state = "running"
            self._save_runtime_state()
            return {"ok": True, "message": "Monitoring resumed.", **self.status()}

    def run_once(self) -> Dict[str, Any]:
        """Trigger an immediate scan in background (no overlap)."""
        with self._lock:
            issue = self._local_execution_issue()
            if issue:
                return {"ok": False, "message": issue, **self.status()}
            if self._is_thread_alive() or self._scheduler_state != "stopped":
                return {"ok": False, "message": "Continuous monitoring is active. Use Pause/Stop or wait for the current scheduled scan.", **self.status()}
            if self._stop_in_progress:
                return {"ok": False, "message": "Monitoring is still stopping; retry after the worker exits.", **self.status()}
            if self._scan_state in {"running", "stopping"} or self._current_run_id is not None or self._is_manual_run_alive():
                return {"ok": False, "message": "A scan is already running.", **self.status()}
            if not self._worker_lock.acquire():
                self._last_error = "Another backend process already owns the monitoring worker lock."
                return {"ok": False, "message": self._last_error, **self.status()}
            stop_event = threading.Event()
            self._active_run_stop_event = stop_event
            self._current_run_id = "pending"
            self._runs_started += 1
            self._scan_state = "running"
            self._scan_stop_requested = False
            self._scan_owner = "manual"
            self._last_error = None
            self._save_runtime_state()

        def _one_shot():
            try:
                manifest = self.engine.run_once(mode="once", stop_event=stop_event)
                self._evaluate_alerts_after_run(manifest)
                with self._lock:
                    self._last_run_id = manifest.run_id
                    self._last_error = manifest.error
                    self._last_completed_at = manifest.ended_at or _utc_now()
            except Exception as e:  # noqa: BLE001
                logger.exception("Manual scan failed.")
                with self._lock:
                    self._last_error = f"{e.__class__.__name__}: {e}"
                    self._last_completed_at = _utc_now()
            finally:
                with self._lock:
                    if self._active_run_thread is threading.current_thread():
                        self._active_run_thread = None
                        self._active_run_stop_event = None
                    self._current_run_id = None
                    self._scan_state = "idle"
                    self._scan_stop_requested = False
                    self._scan_owner = None
                    self._save_runtime_state()
                    self._worker_lock.release()

        t = threading.Thread(target=_one_shot, name="byovd-monitor-once", daemon=True)
        with self._lock:
            self._active_run_thread = t
        try:
            t.start()
        except Exception:
            with self._lock:
                self._active_run_thread = None
                self._active_run_stop_event = None
                self._current_run_id = None
                self._scan_state = "idle"
                self._scan_owner = None
                self._worker_lock.release()
                self._save_runtime_state()
            raise
        return {"ok": True, "message": "Immediate scan started.", **self.status()}

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "interval_seconds": self.config.interval_seconds,
                "runs_dir": str(self.config.runs_dir),
                "state_dir": str(self.config.state_dir),
                "project_root": str(self.config.project_root),
                "stop_on_failure": self.config.stop_on_failure,
                "autostart_enabled": self.config.autostart_enabled,
                "platform": self.config.platform,
                "canonical_outputs_preserved": True,
                "nvd_cache_preserved": True,
                "alert_evaluation": {
                    "name": "alert_evaluation",
                    "after_stage": "risk_assessment",
                    "description": "Evaluate alerts against the scan that just completed; incomplete evidence is UNKNOWN, never clean.",
                    "state": self._alert_evaluation_state,
                },
                "stages": [
                    {
                        "name": s.name,
                        "script": str(s.script),
                        "windows_only": s.windows_only,
                        "timeout_seconds": s.timeout_seconds,
                        "description": s.description,
                    }
                    for s in self.config.stages
                ],
            }

    def update_config(self, interval_seconds: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            if interval_seconds is not None:
                if interval_seconds < 10:
                    raise ValueError("interval_seconds must be >= 10")
                self.config.interval_seconds = int(interval_seconds)
                self._save_runtime_state()
            return {"ok": True, "message": "Configuration updated.", "config": self.get_config(), "status": self.status()}

    # ---------------- manifest/log access ----------------
    def _runs_root(self) -> Path:
        return self.config.runs_dir

    def list_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        root = self._runs_root()
        if not root.exists():
            return []
        manifests = []
        for run_dir in root.iterdir():
            if not run_dir.is_dir():
                continue
            manifest_path = run_dir / "manifest.json"
            if not manifest_path.exists():
                manifests.append({
                    "run_id": run_dir.name,
                    "status": "incomplete",
                    "error": "Run directory has no manifest; completion details are unavailable.",
                    "run_dir": str(run_dir),
                })
                continue
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifests.append(data)
            except Exception:
                manifests.append({
                    "run_id": manifest_path.parent.name,
                    "status": "invalid_manifest",
                    "error": "Manifest could not be read/parsed.",
                    "run_dir": str(manifest_path.parent),
                })
        manifests.sort(key=lambda m: str(m.get("started_at") or m.get("created_at") or ""), reverse=True)
        bounded = manifests[: max(1, min(limit, 200))]
        return [
            self._normalize_run_status(manifest)
            for manifest in [
                self._decorate_run(manifest) if str(manifest.get("status", "")).lower() == "running" else manifest
                for manifest in bounded
            ]
        ]

    def run_history_summary(self) -> Dict[str, int]:
        counts = {"total": 0, "completed": 0, "failed": 0, "partial": 0, "running": 0, "stale": 0, "incomplete": 0}
        root = self._runs_root()
        if not root.exists():
            return counts
        for run_dir in root.iterdir():
            if not run_dir.is_dir():
                continue
            counts["total"] += 1
            manifest_path = run_dir / "manifest.json"
            if not manifest_path.exists():
                counts["incomplete"] += 1
                continue
            try:
                status = str(json.loads(manifest_path.read_text(encoding="utf-8")).get("status") or "").lower()
            except (OSError, UnicodeError, json.JSONDecodeError):
                counts["incomplete"] += 1
                continue
            if status in {"success", "completed"}:
                counts["completed"] += 1
            elif status in {"failed", "error", "timeout"}:
                counts["failed"] += 1
            elif status in {"partial", "stopped"}:
                counts["partial"] += 1
            elif status == "running":
                if self.is_run_active(str(json.loads(manifest_path.read_text(encoding="utf-8")).get("run_id") or "")):
                    counts["running"] += 1
                else:
                    counts["stale"] += 1
            else:
                counts["incomplete"] += 1
        return counts

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
            return None
        run_dir = self._runs_root() / run_id
        if not run_dir.is_dir():
            return None
        manifest_path = run_dir / "manifest.json"
        if not manifest_path.exists():
            return {
                "run_id": run_id,
                "status": "incomplete",
                "error": "Run directory has no manifest; completion details are unavailable.",
                "run_dir": str(run_dir),
            }
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            decorated = self._decorate_run(data) if str(data.get("status", "")).lower() == "running" else data
            return self._normalize_run_status(decorated)
        except Exception:
            return {
                "run_id": run_id,
                "status": "invalid_manifest",
                "error": "Manifest could not be read/parsed.",
                "run_dir": str(manifest_path.parent),
            }

    def get_logs(self, run_id: Optional[str] = None, tail_lines: int = 200) -> Dict[str, Any]:
        tail_lines = max(1, min(tail_lines, 2000))
        if run_id:
            manifest = self.get_run(run_id)
            if manifest is None:
                return {"run_id": run_id, "found": False, "logs": [], "message": "Run not found."}
            logs = []
            run_dir = Path(manifest.get("run_dir") or (self._runs_root() / run_id))
            logs_dir = run_dir / "logs"
            if logs_dir.exists():
                for p in sorted(logs_dir.glob("*.log")):
                    try:
                        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                    except Exception:
                        lines = ["<unable to read log>"]
                    logs.append({"name": p.name, "path": str(p), "tail": lines[-tail_lines:]})
            return {"run_id": run_id, "found": True, "logs": logs}
        # No run_id: return latest run logs summary
        runs = self.list_runs(limit=1)
        if not runs:
            return {"run_id": None, "found": False, "logs": [], "message": "No runs found."}
        return self.get_logs(run_id=runs[0].get("run_id"), tail_lines=tail_lines)

    def newly_discovered_drivers(self, run_id: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        """Return driver rows from a run's discovery output (isolated). Read-only."""
        limit = max(1, min(limit, 1000))
        target_run_id = run_id
        if not target_run_id:
            runs = self.list_runs(limit=1)
            target_run_id = runs[0].get("run_id") if runs else None
        if not target_run_id:
            return {"run_id": None, "found": False, "rows": [], "total": 0, "message": "No runs found."}
        manifest = self.get_run(target_run_id)
        if manifest is None:
            return {"run_id": target_run_id, "found": False, "rows": [], "total": 0, "message": "Run not found."}
        run_dir = Path(manifest.get("run_dir") or (self._runs_root() / target_run_id))
        # prefer enriched then raw
        candidates = [run_dir / "output" / "drivers_enriched.csv", run_dir / "output" / "drivers.csv"]
        for p in candidates:
            if p.exists():
                try:
                    import pandas as pd
                    df = pd.read_csv(p, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8-sig")
                except Exception:
                    return {"run_id": target_run_id, "found": True, "rows": [], "total": 0, "message": f"Failed to read {p.name}."}
                rows = df.fillna("").to_dict(orient="records")
                return {"run_id": target_run_id, "found": True, "source_file": p.name, "rows": rows[:limit], "total": len(rows)}
        return {"run_id": target_run_id, "found": True, "rows": [], "total": 0, "message": "No driver output found for this run (discovery may have been skipped/failed)."}


monitor_service = MonitorService()
monitor_service._load_runtime_state()
