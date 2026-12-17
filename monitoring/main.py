from __future__ import annotations

import argparse
import json
import signal
import threading

from .config import MonitorConfig
from .monitor_engine import MonitorEngine


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="BYOVD monitoring engine (Phase 1)")
    sub = p.add_subparsers(dest="command", required=True)

    once = sub.add_parser("run-once", help="Run the pipeline once")
    once.add_argument("--json", action="store_true", help="Print manifest JSON")

    loop = sub.add_parser("run-loop", help="Run continuously on an interval")
    loop.add_argument("--interval-seconds", type=int, default=None, help="Override scan interval")
    loop.add_argument("--max-runs", type=int, default=None, help="Stop after N runs (for testing)")
    loop.add_argument("--json", action="store_true", help="Print final manifest list JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    config = MonitorConfig.from_env()
    engine = MonitorEngine(config=config)
    stop_event = threading.Event()

    def _handle_stop(signum, frame):  # noqa: ARG001
        stop_event.set()
        print(f"Stop requested (signal {signum}). Finishing current step gracefully...")

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    if args.command == "run-once":
        manifest = engine.run_once(mode="once", stop_event=stop_event)
        if args.json:
            print(json.dumps(manifest.to_dict(), indent=2))
        else:
            print(f"Run: {manifest.run_id}")
            print(f"Status: {manifest.status}")
            print(f"Manifest: {config.runs_dir / manifest.run_id / 'manifest.json'}")
            for s in manifest.stages:
                print(f"- {s.name}: {s.status} ({s.duration_seconds or 0}s) {s.message}")
        return 0 if manifest.status in {"success", "partial", "stopped"} else 1

    if args.command == "run-loop":
        manifests = engine.run_loop(stop_event=stop_event, interval_seconds=args.interval_seconds, max_runs=args.max_runs)
        if args.json:
            print(json.dumps([m.to_dict() for m in manifests], indent=2))
        else:
            print(f"Runs completed: {len(manifests)}")
            for m in manifests:
                print(f"- {m.run_id}: {m.status}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
