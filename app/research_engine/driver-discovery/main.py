
"""
BYOVD Research Platform
Windows Driver Discovery - Application Entry Point

Purpose:
    Run Windows driver discovery and export an inventory to CSV.

Author: BYOVD Research Project
"""

import argparse
import csv
import logging
import os
import sys
from pathlib import Path

from driver_discovery import discover_drivers


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

def _env_path(name: str, default: Path) -> Path:
    value = os.getenv(name, "").strip()
    return Path(value) if value else default

def resolve_paths(args=None):
    parser = argparse.ArgumentParser(description="Windows driver discovery", add_help=False)
    parser.add_argument("--output-csv", default="")
    parser.add_argument("--log-file", default="")
    parsed, _ = parser.parse_known_args(args)
    output_file = Path(parsed.output_csv) if parsed.output_csv else _env_path("BYOVD_DRIVERS_OUTPUT_CSV", BASE_DIR / "output" / "drivers.csv")
    log_file = Path(parsed.log_file) if parsed.log_file else _env_path("BYOVD_DISCOVERY_LOG_FILE", BASE_DIR / "logs" / "discovery.log")
    return output_file, log_file

OUTPUT_FILE, LOG_FILE = resolve_paths()
OUTPUT_DIR = OUTPUT_FILE.parent
LOG_DIR = LOG_FILE.parent


# --------------------------------------------------
# LOGGING CONFIGURATION
# --------------------------------------------------

def configure_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(sys.stdout)
        ],
        force=True
    )


# --------------------------------------------------
# CSV EXPORT
# --------------------------------------------------

def export_to_csv(drivers, output_file):
    output_file.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "Name",
        "DisplayName",
        "State",
        "StartMode",
        "Started",
        "Status",
        "ServiceType",
        "PathName",
        "ResolvedPath",
        "PathExists"
    ]

    with output_file.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames,
            extrasaction="ignore"
        )

        writer.writeheader()
        writer.writerows(drivers)

    logging.info("CSV inventory exported: %s", output_file)


# --------------------------------------------------
# DISCOVERY SUMMARY
# --------------------------------------------------

def display_summary(drivers):
    total = len(drivers)

    running = sum(
        1 for driver in drivers
        if str(driver.get("State", "")).lower() == "running"
    )

    stopped = sum(
        1 for driver in drivers
        if str(driver.get("State", "")).lower() == "stopped"
    )

    existing = sum(
        1 for driver in drivers
        if driver.get("PathExists") == "Yes"
    )

    missing = total - existing

    print("\n" + "=" * 60)
    print("WINDOWS DRIVER DISCOVERY SUMMARY")
    print("=" * 60)

    print(f"Total discovered drivers : {total}")
    print(f"Running drivers          : {running}")
    print(f"Stopped drivers          : {stopped}")
    print(f"Existing driver paths    : {existing}")
    print(f"Missing/unresolved paths : {missing}")

    print("=" * 60)


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

def main(argv=None):
    global OUTPUT_FILE, LOG_FILE, OUTPUT_DIR, LOG_DIR
    OUTPUT_FILE, LOG_FILE = resolve_paths(argv)
    OUTPUT_DIR = OUTPUT_FILE.parent
    LOG_DIR = LOG_FILE.parent

    configure_logging()

    logging.info("BYOVD Windows Driver Discovery started.")

    try:
        if sys.platform != "win32":
            raise RuntimeError(
                "This discovery module must run on Windows."
            )

        logging.info("Starting driver discovery engine...")

        drivers = discover_drivers()

        logging.info(
            "Successfully collected %d driver records.",
            len(drivers)
        )

        export_to_csv(drivers, OUTPUT_FILE)

        display_summary(drivers)

        logging.info("Driver discovery completed successfully.")

    except Exception:
        logging.exception("Driver discovery failed.")
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
