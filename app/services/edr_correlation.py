from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Protocol

from app.services.data_loader import store


_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_HASH_FIELDS = ("SHA256", "DriverSHA256", "FileSHA256", "sha256", "fileSha256")
_NAME_FIELDS = ("Name", "DriverName", "DisplayName", "OriginalFilename", "name", "driver_name")


class CorrelationStore(Protocol):
    def df(self, key: str) -> Any: ...

    def get(self, key: str) -> Any: ...


def _clean(value: Any) -> str:
    return str(value or "").strip()


def _hash(value: Any) -> str:
    candidate = _clean(value).replace(" ", "")
    return candidate.lower() if _SHA256.fullmatch(candidate) else ""


def _name(value: Any) -> str:
    return _clean(value).casefold()


def _first(row: Dict[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        value = _clean(row.get(key))
        if value:
            return value
    return ""


def _select(row: Optional[Dict[str, Any]], keys: Iterable[str]) -> Dict[str, Any]:
    if not row:
        return {}
    return {key: _clean(row.get(key)) or None for key in keys if _clean(row.get(key))}


def _rows(data_store: CorrelationStore, source: str) -> List[Dict[str, Any]]:
    try:
        return data_store.df(source).to_dict(orient="records")
    except KeyError:
        return []


def _matches_identity(
    rows: List[Dict[str, Any]], driver_hash: str, driver_name: str
) -> List[Dict[str, Any]]:
    if driver_hash:
        return [row for row in rows if any(_hash(row.get(field)) == driver_hash for field in _HASH_FIELDS)]
    if driver_name:
        return [row for row in rows if any(_name(row.get(field)) == driver_name for field in _NAME_FIELDS)]
    return []


def correlate_edr_alerts(
    alerts: List[Dict[str, Any]],
    data_store: CorrelationStore = store,
    device_inventory: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Correlate EDR records with local evidence without asserting causality."""
    inventory = _rows(data_store, "drivers_enriched")
    local_inventory_available = bool(
        isinstance(device_inventory, dict)
        and device_inventory.get("scan_status") == "success"
        and isinstance(device_inventory.get("drivers"), list)
    )
    if local_inventory_available:
        inventory.extend(
            row for row in device_inventory["drivers"] if isinstance(row, dict)
        )
    risk_rows = _rows(data_store, "risk")
    blocklist_rows = _rows(data_store, "blocklist")
    driver_level_rows = _rows(data_store, "driver_level")
    cve_evidence_rows = _rows(data_store, "cve_evidence")
    out: List[Dict[str, Any]] = []

    for alert in alerts:
        alert_hash = _hash(alert.get("sha256"))
        alert_name = _name(alert.get("driver_name"))
        inventory_matches = _matches_identity(inventory, alert_hash, alert_name)
        if inventory_matches and alert_hash:
            status = "MATCHED_BY_SHA256"
            confidence = "high"
            matched_driver = inventory_matches[0]
        elif inventory_matches and alert_name:
            status = "POSSIBLE_NAME_MATCH_REQUIRES_REVIEW"
            confidence = "low"
            matched_driver = inventory_matches[0]
        elif alert_hash or alert_name:
            status = "NO_LOCAL_DRIVER_MATCH"
            confidence = "none"
            matched_driver = None
        else:
            status = "INSUFFICIENT_ALERT_EVIDENCE"
            confidence = "none"
            matched_driver = None

        identity_hash = alert_hash
        identity_name = alert_name or (
            _name(_first(matched_driver, _NAME_FIELDS)) if matched_driver else ""
        )
        risk_match = _matches_identity(risk_rows, identity_hash, identity_name)
        blocklist_match = [
            row for row in blocklist_rows
            if identity_hash and any(_hash(row.get(field)) == identity_hash for field in _HASH_FIELDS)
        ]
        cve_id = _clean(alert.get("cve_id")).upper()
        cve_matches = []
        if matched_driver and cve_id:
            cve_matches = [
                row
                for row in driver_level_rows + cve_evidence_rows
                if _clean(row.get("CVE_ID") or row.get("CVE")).upper() == cve_id
                and (
                    (identity_hash and any(_hash(row.get(field)) == identity_hash for field in _HASH_FIELDS))
                    or (
                        not identity_hash
                        and identity_name
                        and any(_name(row.get(field)) == identity_name for field in _NAME_FIELDS)
                    )
                )
            ]

        row = dict(alert)
        row["correlation"] = {
            "status": status,
            "identity_confidence": confidence,
            "human_review_required": True,
            "causality_established": False,
            "message": (
                "A local driver identity matched by SHA256. This does not establish that BYOVD caused the EDR alert."
                if status == "MATCHED_BY_SHA256"
                else "An exact driver-name match is only a lead and requires analyst review."
                if status == "POSSIBLE_NAME_MATCH_REQUIRES_REVIEW"
                else "No direct local driver identity match was found; this is not evidence that the endpoint is safe."
                if status == "NO_LOCAL_DRIVER_MATCH"
                else "The EDR record did not include a driver name or valid SHA256 for correlation."
            ),
            "driver": _select(
                matched_driver,
                (
                    "Name", "DisplayName", "CompanyName", "ProductName", "SHA256",
                    "SignatureStatus", "SignerSubject", "PathExists",
                ),
            ),
            "blocklist_match": bool(blocklist_match),
            "blocklist_evidence": [
                _select(item, ("Name", "SHA256", "RuleID", "RuleId", "FriendlyName", "AnalysisStatus"))
                for item in blocklist_match[:5]
            ],
            "risk": _select(
                risk_match[0] if risk_match else None,
                ("RiskCategory", "RiskLevel", "RiskPriorityScore", "HumanReviewRequired", "Reason"),
            ),
            "cve_evidence": [
                _select(
                    item,
                    (
                        "CVE_ID", "DriverLevelAssessment", "EvidenceAssessment",
                        "ConfirmedVulnerable", "HumanReviewRequired", "EvidenceNote",
                    ),
                )
                for item in cve_matches[:5]
            ],
            "evidence_sources_available": {
                key: bool(data_store.get(key).available)
                for key in ("drivers_enriched", "blocklist", "driver_level", "cve_evidence", "risk")
            } | {"local_device_inventory": local_inventory_available},
        }
        out.append(row)
    return out
