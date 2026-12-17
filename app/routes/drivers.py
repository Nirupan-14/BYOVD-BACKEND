import csv
from io import StringIO

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from app.services.analytics import get_driver, list_drivers
from app.schemas.response_models import (
    DriverDetailResponse,
    DriverInventoryPageResponse,
    DriverInventoryResponse,
)
from app.services.device_driver_inventory import (
    DriverInventoryError,
    DriverInventoryUnavailable,
    DriverScanCancelled,
    DriverScanInProgress,
    device_driver_inventory_service,
)

router = APIRouter()


@router.get("/drivers", response_model=DriverInventoryPageResponse)
def get_drivers(
    q: str = "",
    state: str = "",
    signature: str = "",
    company: str = "",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = "Name",
    sort_dir: str = "asc",
):
    inventory = device_driver_inventory_service.get_inventory()
    result = list_drivers(
        q=q,
        state=state,
        signature=signature,
        company=company,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_dir=sort_dir,
        inventory_records=inventory["drivers"],
    )
    result.update({key: value for key, value in inventory.items() if key != "drivers"})
    return result


@router.get("/drivers/inventory", response_model=DriverInventoryResponse)
def get_driver_inventory():
    return device_driver_inventory_service.get_inventory()


@router.get("/drivers/inventory/export")
def export_driver_inventory():
    inventory = device_driver_inventory_service.get_inventory()
    drivers = inventory["drivers"]
    fieldnames = list(drivers[0].keys()) if drivers else [
        "Name",
        "DisplayName",
        "State",
        "StartMode",
        "PathName",
        "ResolvedPath",
        "PathExists",
        "SHA256",
        "FileVersion",
        "ProductVersion",
        "CompanyName",
        "ProductName",
        "OriginalFilename",
        "SignatureStatus",
        "SignerSubject",
        "Thumbprint",
        "MetadataError",
    ]
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(drivers)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="driver-inventory.csv"'},
    )


@router.post("/drivers/scan", response_model=DriverInventoryResponse)
def scan_driver_inventory():
    try:
        return device_driver_inventory_service.scan_now()
    except DriverScanCancelled as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except DriverInventoryUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except DriverScanInProgress as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except DriverInventoryError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error


@router.post("/drivers/scan/cancel")
def cancel_driver_inventory_scan():
    try:
        return device_driver_inventory_service.request_cancel()
    except DriverInventoryError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error


@router.get("/drivers/{driver_id}", response_model=DriverDetailResponse)
def get_driver_detail(driver_id: str):
    data = get_driver(driver_id)
    if not data:
        raise HTTPException(status_code=404, detail="Driver not found")
    return data
