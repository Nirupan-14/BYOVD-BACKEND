
"""
============================================================
BYOVD RESEARCH PLATFORM
Windows Driver Discovery Engine
============================================================

Module:
    driver_discovery.py

Purpose:
    1. Discover registered Windows system drivers using CIM.
    2. Collect driver service information.
    3. Resolve Windows driver file paths.
    4. Check whether driver files exist.
    5. Remove duplicate records.
    6. Return structured driver inventory.

Collection:
    Read-only Windows system inventory.

Output:
    BYOVD-Research/driver-discovery/output/drivers.csv

Logs:
    BYOVD-Research/driver-discovery/logs/discovery.log
============================================================
"""

import json
import logging
import os
import subprocess

from pathlib import Path


# ============================================================
# 1. PROJECT DIRECTORY CONFIGURATION
# ============================================================

# Current module directory:
# BYOVD-Research/driver-discovery/

CURRENT_DIR = Path(__file__).resolve().parent

# Main project directory:
# BYOVD-Research/

PROJECT_ROOT = CURRENT_DIR.parent

# Driver discovery directory
DRIVER_DISCOVERY_DIR = PROJECT_ROOT / "driver-discovery"

# Output directory
OUTPUT_DIR = DRIVER_DISCOVERY_DIR / "output"

# Log directory
LOG_DIR = DRIVER_DISCOVERY_DIR / "logs"

# Output CSV file
OUTPUT_FILE = OUTPUT_DIR / "drivers.csv"

# Log file
LOG_FILE = Path(os.getenv("BYOVD_DISCOVERY_LOG_FILE", str(LOG_DIR / "discovery.log")))


# ============================================================
# 2. DIRECTORY INITIALIZATION
# ============================================================

def initialize_directories():
    """
    Create required project directories if they do not exist.
    """

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True
    )


# ============================================================
# 3. LOGGING CONFIGURATION
# ============================================================

def configure_logging():
    """
    Configure application logging.
    """

    initialize_directories()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[
            logging.FileHandler(
                LOG_FILE,
                encoding="utf-8"
            ),
            logging.StreamHandler()
        ],
        force=True
    )


# ============================================================
# 4. POWERSHELL DISCOVERY QUERY
# ============================================================

POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'

$drivers = @(
    Get-CimInstance -ClassName Win32_SystemDriver |
    Select-Object `
        Name,
        DisplayName,
        State,
        StartMode,
        Started,
        Status,
        ServiceType,
        PathName
)

ConvertTo-Json -InputObject $drivers -Depth 4 -Compress
"""


# ============================================================
# 5. EXECUTE POWERSHELL
# ============================================================

def execute_powershell():
    """
    Execute PowerShell CIM query to retrieve Windows drivers.

    Returns:
        list: Raw Windows driver records.
    """

    logging.info("Executing Windows driver discovery query.")

    try:

        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                POWERSHELL_SCRIPT
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False
        )

        if result.returncode != 0:

            raise RuntimeError(
                "PowerShell execution failed: "
                + result.stderr.strip()
            )

        if not result.stdout.strip():

            logging.warning(
                "PowerShell returned no driver records."
            )

            return []

        data = json.loads(result.stdout)

        # PowerShell returns an object instead of an array
        # when only one driver is discovered.

        if isinstance(data, dict):
            data = [data]

        if not isinstance(data, list):

            raise ValueError(
                "Unexpected PowerShell response format."
            )

        logging.info(
            "Retrieved %d raw driver records.",
            len(data)
        )

        return data

    except subprocess.TimeoutExpired as error:

        logging.error(
            "PowerShell discovery timed out."
        )

        raise RuntimeError(
            "Windows driver discovery timed out."
        ) from error

    except json.JSONDecodeError as error:

        logging.error(
            "Failed to parse PowerShell JSON response."
        )

        raise RuntimeError(
            "Invalid JSON returned by PowerShell."
        ) from error


# ============================================================
# 6. RESOLVE WINDOWS DRIVER PATH
# ============================================================

def resolve_driver_path(raw_path):
    """
    Normalize Windows driver paths.

    Handles:
        - Quoted paths
        - Environment variables
        - SystemRoot paths
        - NT object manager prefixes
        - Common system32 paths

    Returns:
        str: Resolved driver file path.
    """

    if not raw_path:
        return ""

    path = str(raw_path).strip()

    # --------------------------------------------------------
    # Extract quoted file path
    # --------------------------------------------------------

    if path.startswith('"'):

        end_quote = path.find('"', 1)

        if end_quote != -1:

            path = path[1:end_quote]

    else:

        # ----------------------------------------------------
        # Extract .sys file path before any arguments
        # ----------------------------------------------------

        sys_index = path.lower().find(".sys")

        if sys_index != -1:

            path = path[:sys_index + 4]

    # --------------------------------------------------------
    # Expand Windows environment variables
    # --------------------------------------------------------

    path = os.path.expandvars(path)

    system_root = os.environ.get(
        "SystemRoot",
        r"C:\Windows"
    )

    # --------------------------------------------------------
    # Resolve SystemRoot paths
    # --------------------------------------------------------

    if path.lower().startswith(r"\systemroot"):

        path = (
            system_root
            + path[len(r"\SystemRoot"):]
        )

    elif path.lower().startswith("systemroot\\"):

        path = (
            system_root
            + path[len("SystemRoot"):]
        )

    # --------------------------------------------------------
    # Remove NT device prefixes
    # --------------------------------------------------------

    if path.startswith(r"\??\\"):

        path = path[4:]

    elif path.startswith("\\??\\"):

        path = path[4:]

    # --------------------------------------------------------
    # Resolve common System32 paths
    # --------------------------------------------------------

    if path.lower().startswith(r"\system32\\"):

        path = str(
            Path(system_root) / path.lstrip("\\")
        )

    return path


# ============================================================
# 7. CHECK DRIVER FILE EXISTENCE
# ============================================================

def check_driver_file(resolved_path):
    """
    Check whether the resolved driver file exists.

    Returns:
        Yes, No, No path or Unknown.
    """

    if not resolved_path:

        return "No path"

    try:

        if Path(resolved_path).is_file():

            return "Yes"

        return "No"

    except (OSError, ValueError) as error:

        logging.warning(
            "Could not validate driver path %s: %s",
            resolved_path,
            error
        )

        return "Unknown"


# ============================================================
# 8. NORMALIZE DRIVER RECORD
# ============================================================

def normalise_driver_record(driver):
    """
    Convert raw CIM driver data into a consistent structure.
    """

    raw_path = driver.get("PathName") or ""

    resolved_path = resolve_driver_path(raw_path)

    record = {

        "Name": driver.get("Name") or "",

        "DisplayName": driver.get("DisplayName") or "",

        "State": driver.get("State") or "",

        "StartMode": driver.get("StartMode") or "",

        "Started": driver.get("Started", ""),

        "Status": driver.get("Status") or "",

        "ServiceType": driver.get("ServiceType") or "",

        "PathName": raw_path,

        "ResolvedPath": resolved_path,

        "PathExists": check_driver_file(
            resolved_path
        )
    }

    return record


# ============================================================
# 9. REMOVE DUPLICATE DRIVER RECORDS
# ============================================================

def remove_duplicate_drivers(drivers):
    """
    Remove duplicate driver service records.

    Duplicate key:
        Driver name + original driver path.
    """

    unique_drivers = []

    seen = set()

    for driver in drivers:

        unique_key = (

            driver.get("Name", "").lower(),

            driver.get("PathName", "").lower()

        )

        if unique_key in seen:

            continue

        seen.add(unique_key)

        unique_drivers.append(driver)

    return unique_drivers


# ============================================================
# 10. DISCOVER WINDOWS DRIVERS
# ============================================================

def discover_drivers():
    """
    Main driver discovery function.

    Returns:
        list: Normalized Windows driver inventory.
    """

    configure_logging()

    logging.info("=" * 60)

    logging.info(
        "BYOVD WINDOWS DRIVER DISCOVERY STARTED"
    )

    logging.info(
        "Project root: %s",
        PROJECT_ROOT
    )

    logging.info(
        "Output directory: %s",
        OUTPUT_DIR
    )

    logging.info("=" * 60)

    # --------------------------------------------------------
    # Execute Windows discovery
    # --------------------------------------------------------

    raw_drivers = execute_powershell()

    if not raw_drivers:

        logging.warning(
            "No Windows system drivers discovered."
        )

        return []

    # --------------------------------------------------------
    # Normalize driver records
    # --------------------------------------------------------

    logging.info(
        "Normalizing driver records..."
    )

    discovered_drivers = []

    for driver in raw_drivers:

        try:

            record = normalise_driver_record(driver)

            discovered_drivers.append(record)

        except Exception:

            logging.exception(
                "Failed to normalize a driver record."
            )

    # --------------------------------------------------------
    # Remove duplicates
    # --------------------------------------------------------

    discovered_drivers = remove_duplicate_drivers(
        discovered_drivers
    )

    # --------------------------------------------------------
    # Sort records
    # --------------------------------------------------------

    discovered_drivers.sort(
        key=lambda item: item["Name"].lower()
    )

    # --------------------------------------------------------
    # Final summary
    # --------------------------------------------------------

    logging.info(
        "Total raw records: %d",
        len(raw_drivers)
    )

    logging.info(
        "Unique driver records: %d",
        len(discovered_drivers)
    )

    logging.info(
        "Driver discovery engine completed."
    )

    return discovered_drivers


# ============================================================
# 11. MODULE TEST
# ============================================================

if __name__ == "__main__":

    try:

        drivers = discover_drivers()

        print("\nDiscovered drivers:", len(drivers))

        for driver in drivers[:10]:

            print(
                driver["Name"],
                "|",
                driver["State"],
                "|",
                driver["ResolvedPath"]
            )

        print("\nOutput CSV location:")
        print(OUTPUT_FILE)

    except Exception:

        logging.exception(
            "Driver discovery module test failed."
        )
