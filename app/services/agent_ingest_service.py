from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from app.config import BACKEND_DIR


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_id(value: str) -> str:
    cleaned = "".join(ch for ch in str(value or "") if ch.isalnum() or ch in {"-", "_"}).strip()
    return cleaned[:128]


class AgentIngestService:
    """Stores results submitted by a trusted Windows agent.

    This is the cloud-safe boundary: the hosted backend never executes Windows driver
    discovery/analysis. A local Windows agent runs the research pipeline and posts
    sanitized results here using a shared secret.
    """

    def __init__(self, root: Path | None = None):
        self.root = (root or (BACKEND_DIR / "data" / "agent-ingest")).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _device_root(self, device: Dict[str, Any]) -> Path:
        device_id = _safe_id(device.get("device_id") or device.get("hostname") or "unknown-device")
        if not device_id:
            device_id = "unknown-device"
        root = self.root / device_id
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _write_json(self, path: Path, payload: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)

    def ingest_inventory(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        device = payload.get("device") if isinstance(payload.get("device"), dict) else {}
        drivers = payload.get("drivers") if isinstance(payload.get("drivers"), list) else None
        if drivers is None:
            raise ValueError("drivers must be a list")
        device_root = self._device_root(device)
        run_id = _safe_id((payload.get("scan") or {}).get("run_id") if isinstance(payload.get("scan"), dict) else "") or uuid.uuid4().hex
        scan = payload.get("scan") if isinstance(payload.get("scan"), dict) else {}
        manifest = {
            "run_id": run_id,
            "status": scan.get("status") or "completed",
            "started_at": scan.get("started_at"),
            "completed_at": scan.get("completed_at") or _utc_now(),
            "device": device,
            "driver_count": len(drivers),
            "warnings": payload.get("warnings") if isinstance(payload.get("warnings"), list) else [],
            "errors": payload.get("errors") if isinstance(payload.get("errors"), list) else [],
            "source": "windows_agent_ingest",
        }
        run_dir = device_root / "inventory" / "runs" / run_id
        self._write_json(run_dir / "manifest.json", manifest)
        self._write_json(run_dir / "drivers.json", {"device": device, "scan": manifest, "drivers": drivers})
        self._write_json(device_root / "inventory" / "latest.json", manifest)
        return {"ok": True, "message": "Inventory ingested.", "device_id": device.get("device_id"), "run_id": run_id, "drivers": len(drivers)}

    def ingest_analysis(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        kind = _safe_id(payload.get("analysis_kind"))
        if kind not in {"blocklist", "cve", "risk", "evidence"}:
            raise ValueError("analysis_kind must be one of: blocklist, cve, risk, evidence")
        device = payload.get("device") if isinstance(payload.get("device"), dict) else {}
        run = payload.get("run") if isinstance(payload.get("run"), dict) else {}
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        device_root = self._device_root(device)
        run_id = _safe_id(run.get("run_id")) or uuid.uuid4().hex
        manifest = {
            "run_id": run_id,
            "analysis_kind": kind,
            "status": run.get("status") or "completed",
            "started_at": run.get("started_at"),
            "completed_at": run.get("completed_at") or _utc_now(),
            "device": device,
            "source": "windows_agent_ingest",
        }
        run_dir = device_root / kind / "runs" / run_id
        self._write_json(run_dir / "manifest.json", manifest)
        self._write_json(run_dir / "result.json", {"manifest": manifest, "result": result})
        self._write_json(device_root / kind / "latest.json", manifest)
        return {"ok": True, "message": f"{kind} analysis ingested.", "device_id": device.get("device_id"), "run_id": run_id}

    def status(self) -> Dict[str, Any]:
        devices: List[Dict[str, Any]] = []
        for device_dir in sorted(self.root.iterdir()) if self.root.exists() else []:
            if not device_dir.is_dir():
                continue
            item: Dict[str, Any] = {"device_id": device_dir.name}
            for kind in ("inventory", "blocklist", "cve", "risk", "evidence"):
                latest = device_dir / kind / "latest.json"
                if latest.exists():
                    try:
                        item[kind] = json.loads(latest.read_text(encoding="utf-8"))
                    except Exception:
                        item[kind] = {"error": "unreadable"}
            devices.append(item)
        return {"ok": True, "root": str(self.root), "devices": devices, "total_devices": len(devices)}


agent_ingest_service = AgentIngestService()
