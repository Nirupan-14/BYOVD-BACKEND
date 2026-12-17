from __future__ import annotations

import os
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, TextIO


@dataclass
class CommandResult:
    command: List[str]
    exit_code: Optional[int]
    duration_seconds: float
    stdout: str
    stderr: str
    timed_out: bool
    error: Optional[str] = None


def run_command(
    command: List[str],
    *,
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    timeout_seconds: int = 1800,
    stdout_log_path: Optional[Path] = None,
    stderr_log_path: Optional[Path] = None,
) -> CommandResult:
    """Run a command without a shell while capturing and streaming both output streams."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    started = time.monotonic()
    proc: Optional[subprocess.Popen[str]] = None
    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []
    stream_errors: List[str] = []
    try:
        proc = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=merged_env,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        def capture_stream(stream: TextIO, log_path: Optional[Path], chunks: List[str], name: str) -> None:
            try:
                if log_path is not None:
                    log_path.parent.mkdir(parents=True, exist_ok=True)
                    log_file = log_path.open("w", encoding="utf-8", newline="")
                else:
                    log_file = open(os.devnull, "w", encoding="utf-8")
                with log_file:
                    for line in stream:
                        chunks.append(line)
                        log_file.write(line)
                        log_file.flush()
            except OSError as exc:
                stream_errors.append(f"Could not capture {name}: {exc}")
                for line in stream:
                    chunks.append(line)
            finally:
                stream.close()

        stdout_thread = threading.Thread(
            target=capture_stream,
            args=(proc.stdout, stdout_log_path, stdout_chunks, "stdout"),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=capture_stream,
            args=(proc.stderr, stderr_log_path, stderr_chunks, "stderr"),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()
        timed_out = False
        try:
            exit_code = proc.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            exit_code = proc.wait()
        stdout_thread.join()
        stderr_thread.join()

        duration = round(time.monotonic() - started, 3)
        error = f"Timed out after {timeout_seconds}s" if timed_out else None
        if stream_errors:
            error = "; ".join(([error] if error else []) + stream_errors)
        return CommandResult(
            command=command,
            exit_code=None if timed_out else exit_code,
            duration_seconds=duration,
            stdout="".join(stdout_chunks),
            stderr="".join(stderr_chunks),
            timed_out=timed_out,
            error=error,
        )
    except Exception as e:  # noqa: BLE001
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        duration = time.monotonic() - started
        return CommandResult(
            command=command,
            exit_code=None,
            duration_seconds=round(duration, 3),
            stdout="",
            stderr="",
            timed_out=False,
            error=f"{e.__class__.__name__}: {e}",
        )
