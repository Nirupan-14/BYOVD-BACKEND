from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class StageResult:
    name: str
    script: str
    status: str  # pending|running|success|failed|skipped|timeout
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    exit_code: Optional[int] = None
    command: List[str] = field(default_factory=list)
    stdout_log: Optional[str] = None
    stderr_log: Optional[str] = None
    message: str = ""
    skip_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RunManifest:
    run_id: str
    mode: str  # once|continuous
    status: str  # running|success|failed|partial|stopped
    created_at: str
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    project_root: str = ""
    platform: str = ""
    python_executable: str = ""
    run_dir: str = ""
    canonical_outputs_preserved: bool = True
    nvd_cache_preserved: bool = True
    stop_requested: bool = False
    error: Optional[str] = None
    stages: List[StageResult] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            **asdict(self),
            "stages": [s.to_dict() for s in self.stages],
        }
