from __future__ import annotations

import os
import sys
from pathlib import Path

from app.config import APP_ENV, LOCAL_ANALYSIS_ENABLED, PROJECT_ROOT


def local_analysis_available(script_path: Path | None = None) -> tuple[bool, str]:
    """Whether this process may execute local Windows/research-engine scripts.

    Cloud/Render deployments are read-only by default. Local Windows analysis is opt-in
    and requires a Windows host plus the requested research-engine script.
    """
    if APP_ENV not in {"production", "staging", "cloud"}:
        return True, "Local analysis allowed in development mode."
    if not LOCAL_ANALYSIS_ENABLED:
        return False, (
            "Local Windows analysis is disabled in cloud mode. This backend accepts results from a "
            "Windows agent; enable BYOVD_LOCAL_ANALYSIS_ENABLED=true only on a trusted Windows host."
        )
    if sys.platform != "win32":
        return False, "Local Windows analysis requires a Windows host (driver discovery is Windows-only)."
    if script_path is not None and not Path(script_path).exists():
        return False, (
            "Research engine script is not available on this host. Configure BYOVD_PROJECT_ROOT "
            f"to a checkout containing the required script ({Path(script_path).name})."
        )
    _ = PROJECT_ROOT
    return True, "Local Windows analysis is enabled."
