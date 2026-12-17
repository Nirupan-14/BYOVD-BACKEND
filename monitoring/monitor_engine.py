from __future__ import annotations

import ctypes
import errno
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .config import MonitorConfig
from .models import RunManifest, StageResult, utc_now
from .runner import CommandResult, run_command
from .stage_runner import ensure_run_layout


class RunLockError(RuntimeError):
    pass


_RUN_LOCK_GUARD = threading.RLock()


class _RunLockGuard:
    def __init__(self, path: Path):
        self.path = path
        self.fd: Optional[int] = None

    def __enter__(self):
        _RUN_LOCK_GUARD.acquire()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
            if os.name == "nt":
                import msvcrt

                if os.fstat(self.fd).st_size == 0:
                    os.write(self.fd, b"\0")
                os.lseek(self.fd, 0, os.SEEK_SET)
                msvcrt.locking(self.fd, msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(self.fd, fcntl.LOCK_EX)
            return self
        except Exception:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None
            _RUN_LOCK_GUARD.release()
            raise

    def __exit__(self, *_exc):
        try:
            if self.fd is not None:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(self.fd, 0, os.SEEK_SET)
                    msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(self.fd, fcntl.LOCK_UN)
                os.close(self.fd)
                self.fd = None
        finally:
            _RUN_LOCK_GUARD.release()


def _pid_is_alive(pid: int) -> Optional[bool]:
    if pid <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return False
            return None
        return True

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    kernel32.GetExitCodeProcess.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    handle = kernel32.OpenProcess(0x1000, 0, pid)
    if not handle:
        error = ctypes.get_last_error()
        return False if error == 87 else None
    try:
        exit_code = ctypes.c_ulong()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return None
        return exit_code.value == 259
    finally:
        kernel32.CloseHandle(handle)


def run_lock_is_active(lock_file: Path, run_id: str, expected_pid: Optional[int] = None) -> bool:
    try:
        payload = json.loads(lock_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict):
        return False
    pid = payload.get("pid")
    if not isinstance(pid, int) or _pid_is_alive(pid) is not True:
        return False
    if expected_pid is not None and pid != expected_pid:
        return False
    return payload.get("run_id") == run_id


class RunLock:
    """Simple cross-platform lock using atomic file creation."""

    def __init__(self, lock_file: Path):
        self.lock_file = lock_file
        self.fd: Optional[int] = None
        self._token = uuid.uuid4().hex

    def acquire(self) -> None:
        guard = _RunLockGuard(self.lock_file.with_name(f"{self.lock_file.name}.guard"))
        with guard:
            try:
                self.fd = os.open(str(self.lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError as exc:
                details = ""
                if self._recover_verified_stale_lock():
                    try:
                        self.fd = os.open(str(self.lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    except FileExistsError:
                        self.fd = None
                if self.fd is None:
                    try:
                        details = self.lock_file.read_text(encoding="utf-8").strip()
                    except OSError:
                        details = ""
                    msg = "Another monitoring run is already active or its lock owner could not be verified."
                    if details:
                        msg += f" Lock details: {details}"
                    raise RunLockError(msg) from exc
            payload = {
                "pid": os.getpid(),
                "acquired_at": utc_now(),
                "token": self._token,
            }
            os.write(self.fd, json.dumps(payload).encode("utf-8"))

    def _recover_verified_stale_lock(self) -> bool:
        try:
            initial_stat = self.lock_file.stat()
            content = self.lock_file.read_text(encoding="utf-8")
            payload = json.loads(content)
            pid = payload.get("pid") if isinstance(payload, dict) else None
            if not isinstance(pid, int) or _pid_is_alive(pid) is not False:
                return False
            current_stat = self.lock_file.stat()
            if (
                (current_stat.st_dev, current_stat.st_ino, current_stat.st_size, current_stat.st_mtime_ns)
                != (initial_stat.st_dev, initial_stat.st_ino, initial_stat.st_size, initial_stat.st_mtime_ns)
                or self.lock_file.read_text(encoding="utf-8") != content
            ):
                return False
            self.lock_file.unlink()
            return True
        except (OSError, UnicodeError, json.JSONDecodeError):
            return False

    def set_run_id(self, run_id: str) -> None:
        with _RunLockGuard(self.lock_file.with_name(f"{self.lock_file.name}.guard")):
            try:
                payload = json.loads(self.lock_file.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                return
            if not isinstance(payload, dict) or payload.get("token") != self._token:
                return
            payload["run_id"] = run_id
            self.lock_file.write_text(json.dumps(payload), encoding="utf-8")

    def release(self) -> None:
        try:
            if self.fd is not None:
                os.close(self.fd)
        finally:
            self.fd = None
            with _RunLockGuard(self.lock_file.with_name(f"{self.lock_file.name}.guard")):
                try:
                    payload = json.loads(self.lock_file.read_text(encoding="utf-8"))
                except (OSError, UnicodeError, json.JSONDecodeError):
                    return
                if isinstance(payload, dict) and payload.get("token") == self._token:
                    self.lock_file.unlink(missing_ok=True)


class MonitorEngine:
    def __init__(
        self,
        config: Optional[MonitorConfig] = None,
        command_runner: Callable[..., CommandResult] = run_command,
    ):
        self.config = config or MonitorConfig.from_env()
        self.command_runner = command_runner
        self._local_run_guard = threading.Lock()

    def _new_run_dir(self) -> Path:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_id = f"{ts}_{uuid.uuid4().hex[:8]}"
        run_dir = self.config.runs_dir / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        (run_dir / "logs").mkdir(parents=True, exist_ok=True)
        return run_dir

    def _manifest_path(self, run_dir: Path) -> Path:
        return run_dir / "manifest.json"

    def _write_json(self, path: Path, data: Dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(path)

    def _write_manifest(self, run_dir: Path, manifest: RunManifest) -> None:
        data = manifest.to_dict()
        self._write_json(self._manifest_path(run_dir), data)
        self._write_json(self.config.latest_run_file, data)

    def _write_latest_success(self, manifest: RunManifest) -> None:
        self._write_json(self.config.latest_success_file, manifest.to_dict())

    def _log_path(self, run_dir: Path, stage_name: str, stream: str) -> Path:
        safe = "".join(c if c.isalnum() or c in {"-", "_"} else "_" for c in stage_name)
        return run_dir / "logs" / f"{safe}.{stream}.log"

    def _write_stage_logs(self, run_dir: Path, stage: StageResult, result: CommandResult) -> None:
        stdout_path = self._log_path(run_dir, stage.name, "stdout")
        stderr_path = self._log_path(run_dir, stage.name, "stderr")
        stdout_path.write_text(result.stdout or "", encoding="utf-8")
        stderr_path.write_text(result.stderr or "", encoding="utf-8")
        stage.stdout_log = str(stdout_path)
        stage.stderr_log = str(stderr_path)

    def _should_skip_for_platform(self, stage_windows_only: bool) -> Optional[str]:
        if stage_windows_only and self.config.platform != "win32":
            return f"Skipped: Windows-specific stage requires Windows (current platform: {self.config.platform})."
        return None

    def _build_command(self, script: Path) -> List[str]:
        return [self.config.python_executable, str(script)]

    def _command_for_stage(self, stage_name: str, script: Path, run_dir: Path) -> tuple[List[str], Dict[str, str]]:
        """Phase 2: per-run isolated output wiring for known stages; fallback preserves Phase 1 behavior."""
        command = self._build_command(script)
        try:
            from .stage_runner import stage_env_for
            env = stage_env_for(self.config, stage_name, run_dir)
        except ValueError:
            env = self.config.stage_env(run_dir)
        return command, env

    def run_once(self, mode: str = "once", stop_event: Optional[threading.Event] = None) -> RunManifest:
        self.config.ensure_dirs()
        if not self._local_run_guard.acquire(blocking=False):
            raise RunLockError("Another monitoring run is active in this process.")

        lock = RunLock(self.config.lock_file)
        lock_acquired = False
        run_dir: Optional[Path] = None
        manifest: Optional[RunManifest] = None
        try:
            lock.acquire()
            lock_acquired = True
            run_dir = self._new_run_dir()
            lock.set_run_id(run_dir.name)
            ensure_run_layout(run_dir)
            manifest = RunManifest(
                run_id=run_dir.name,
                mode=mode,
                status="running",
                created_at=utc_now(),
                started_at=utc_now(),
                project_root=str(self.config.project_root),
                platform=self.config.platform,
                python_executable=self.config.python_executable,
                run_dir=str(run_dir),
            )
            # Pre-populate stage plan for observability.
            for s in self.config.stages:
                manifest.stages.append(StageResult(name=s.name, script=str(s.script), status="pending"))
            self._write_manifest(run_dir, manifest)

            failed = False
            stopped = False
            for idx, stage_def in enumerate(self.config.stages):
                stage = manifest.stages[idx]
                if stop_event and stop_event.is_set():
                    stopped = True
                    stage.status = "skipped"
                    stage.skip_reason = "Stop requested before stage start."
                    stage.message = stage.skip_reason
                    self._write_manifest(run_dir, manifest)
                    continue

                skip_reason = self._should_skip_for_platform(stage_def.windows_only)
                if skip_reason:
                    stage.status = "skipped"
                    stage.skip_reason = skip_reason
                    stage.message = skip_reason
                    self._write_manifest(run_dir, manifest)
                    continue

                if failed and self.config.stop_on_failure:
                    stage.status = "skipped"
                    stage.skip_reason = "Skipped because a previous stage failed and stop_on_failure is enabled."
                    stage.message = stage.skip_reason
                    self._write_manifest(run_dir, manifest)
                    continue

                command, env = self._command_for_stage(stage_def.name, stage_def.script, run_dir)
                stage.status = "running"
                stage.started_at = utc_now()
                stage.command = command
                stage.stdout_log = str(self._log_path(run_dir, stage.name, "stdout"))
                stage.stderr_log = str(self._log_path(run_dir, stage.name, "stderr"))
                self._write_manifest(run_dir, manifest)

                stage_started = time.monotonic()
                try:
                    result = self.command_runner(
                        command,
                        cwd=self.config.project_root,
                        env=env,
                        timeout_seconds=stage_def.timeout_seconds,
                        stdout_log_path=Path(stage.stdout_log),
                        stderr_log_path=Path(stage.stderr_log),
                    )
                except Exception as e:  # noqa: BLE001
                    result = CommandResult(
                        command=command,
                        exit_code=None,
                        duration_seconds=round(time.monotonic() - stage_started, 3),
                        stdout="",
                        stderr=f"{e.__class__.__name__}: {e}\n",
                        timed_out=False,
                        error=f"{e.__class__.__name__}: {e}",
                    )

                stage.ended_at = utc_now()
                stage.duration_seconds = result.duration_seconds
                stage.exit_code = result.exit_code
                self._write_stage_logs(run_dir, stage, result)

                if result.timed_out:
                    stage.status = "timeout"
                    stage.message = result.error or "Stage timed out."
                    failed = True
                elif result.error is not None:
                    stage.status = "failed"
                    stage.message = result.error
                    failed = True
                elif result.exit_code == 0:
                    stage.status = "success"
                    stage.message = "Stage completed successfully."
                else:
                    stage.status = "failed"
                    stage.message = f"Stage exited with code {result.exit_code}."
                    failed = True

                self._write_manifest(run_dir, manifest)

                if stop_event and stop_event.is_set():
                    # Graceful: do not start next stage.
                    stopped = True

            manifest.ended_at = utc_now()
            if manifest.started_at:
                start_dt = datetime.fromisoformat(manifest.started_at)
                end_dt = datetime.fromisoformat(manifest.ended_at)
                manifest.duration_seconds = round((end_dt - start_dt).total_seconds(), 3)
            manifest.stop_requested = bool(stop_event and stop_event.is_set())

            statuses = [s.status for s in manifest.stages]
            manifest.summary = {
                "total": len(statuses),
                "success": sum(1 for s in statuses if s == "success"),
                "failed": sum(1 for s in statuses if s == "failed"),
                "timeout": sum(1 for s in statuses if s == "timeout"),
                "skipped": sum(1 for s in statuses if s == "skipped"),
                "pending": sum(1 for s in statuses if s == "pending"),
            }

            if manifest.summary["failed"] or manifest.summary["timeout"]:
                manifest.status = "failed"
                manifest.error = "One or more stages failed."
            elif stopped:
                # Stopped gracefully; may be partial if not all executed.
                manifest.status = "stopped" if manifest.summary["success"] == 0 else "partial"
            elif manifest.summary["skipped"] > 0:
                # Partial when any stage skipped (platform gate / dependency / stop) but no failures.
                manifest.status = "partial"
            elif manifest.summary["success"] > 0:
                manifest.status = "success"
            else:
                manifest.status = "partial"

            self._write_manifest(run_dir, manifest)
            if manifest.status == "success":
                self._write_latest_success(manifest)
            return manifest
        except Exception as e:  # noqa: BLE001
            if manifest is not None and run_dir is not None:
                ended_at = utc_now()
                manifest.status = "failed"
                manifest.error = f"{e.__class__.__name__}: {e}"
                manifest.ended_at = ended_at
                for stage in manifest.stages:
                    if stage.status == "running":
                        stage.status = "failed"
                        stage.ended_at = ended_at
                        if stage.started_at:
                            stage.duration_seconds = round(
                                (
                                    datetime.fromisoformat(ended_at)
                                    - datetime.fromisoformat(stage.started_at)
                                ).total_seconds(),
                                3,
                            )
                        stage.message = manifest.error
                if manifest.started_at:
                    manifest.duration_seconds = round(
                        (
                            datetime.fromisoformat(ended_at)
                            - datetime.fromisoformat(manifest.started_at)
                        ).total_seconds(),
                        3,
                    )
                statuses = [stage.status for stage in manifest.stages]
                manifest.summary = {
                    "total": len(statuses),
                    "success": sum(status == "success" for status in statuses),
                    "failed": sum(status == "failed" for status in statuses),
                    "timeout": sum(status == "timeout" for status in statuses),
                    "skipped": sum(status == "skipped" for status in statuses),
                    "pending": sum(status == "pending" for status in statuses),
                }
                self._write_manifest(run_dir, manifest)
            raise
        finally:
            try:
                if lock_acquired:
                    lock.release()
            finally:
                self._local_run_guard.release()

    def run_loop(
        self,
        stop_event: threading.Event,
        interval_seconds: Optional[int] = None,
        max_runs: Optional[int] = None,
    ) -> List[RunManifest]:
        """Continuous mode. Runs until stop_event is set or max_runs reached."""
        interval = self.config.interval_seconds if interval_seconds is None else max(1, int(interval_seconds))
        runs: List[RunManifest] = []
        count = 0
        while not stop_event.is_set():
            manifest = self.run_once(mode="continuous", stop_event=stop_event)
            runs.append(manifest)
            count += 1
            if max_runs is not None and count >= max_runs:
                break
            if stop_event.is_set():
                break
            # Wait in small increments so stop is responsive.
            remaining = interval
            while remaining > 0 and not stop_event.is_set():
                step = min(1.0, remaining)
                stop_event.wait(step)
                remaining -= step
        return runs
