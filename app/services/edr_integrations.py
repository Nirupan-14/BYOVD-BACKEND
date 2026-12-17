from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote, urlencode, urlparse

import requests

from app.services.edr_correlation import correlate_edr_alerts
from app.services.device_driver_inventory import device_driver_inventory_service


PROVIDER_NAMES = {
    "defender": "Microsoft Defender for Endpoint",
    "crowdstrike": "CrowdStrike Falcon",
    "sentinelone": "SentinelOne",
}
REQUEST_TIMEOUT_SECONDS = 20
MAX_RECORDS = 100


class EDRIntegrationError(RuntimeError):
    pass


@dataclass(frozen=True)
class ProviderConfig:
    enabled: bool
    configured: bool
    missing: tuple[str, ...]
    values: Dict[str, str]


def _enabled(name: str) -> bool:
    return os.getenv(name, "").strip().casefold() in {"1", "true", "yes", "on"}


def _read_config(enabled_key: str, keys: Dict[str, str]) -> ProviderConfig:
    values = {name: os.getenv(env_name, "").strip() for name, env_name in keys.items()}
    missing = tuple(name for name, value in values.items() if not value)
    return ProviderConfig(
        enabled=_enabled(enabled_key),
        configured=not missing,
        missing=missing,
        values=values,
    )


def _valid_https_base_url(value: str, label: str) -> str:
    parsed = urlparse(value)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise EDRIntegrationError(f"{label} base URL must be an HTTPS URL without embedded credentials.")
    return value.rstrip("/")


def _records(payload: Any, *keys: str) -> List[Dict[str, Any]]:
    current = payload
    for key in keys:
        if not isinstance(current, dict):
            return []
        current = current.get(key)
    if isinstance(current, list):
        return [item for item in current if isinstance(item, dict)]
    return []


def _values(payload: Any, *keys: str) -> List[Any]:
    current = payload
    for key in keys:
        if not isinstance(current, dict):
            return []
        current = current.get(key)
    return current if isinstance(current, list) else []


def _text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _driver_observables(record: Dict[str, Any], nested: Any = None) -> Dict[str, Optional[str]]:
    candidates = [record]
    if isinstance(nested, list):
        candidates.extend(item for item in nested if isinstance(item, dict))
    for key in ("evidence", "fileEvidence", "behaviors", "relatedEntities"):
        values = record.get(key)
        if isinstance(values, list):
            candidates.extend(item for item in values if isinstance(item, dict))

    digest = None
    driver_name = None
    cve_id = None
    for item in candidates:
        if not digest:
            for key in ("sha256", "fileSha256", "file_sha256", "hashSha256", "SHA256"):
                candidate = _text(item.get(key))
                if candidate and re.fullmatch(r"[a-fA-F0-9]{64}", candidate):
                    digest = candidate.lower()
                    break
        if not driver_name:
            for key in ("driver_name", "fileName", "file_name", "filename", "filePath", "file_path"):
                candidate = _text(item.get(key))
                if candidate:
                    basename = candidate.replace("\\", "/").rsplit("/", 1)[-1]
                    if basename.casefold().endswith(".sys"):
                        driver_name = basename
                        break
        if not cve_id:
            content = " ".join(
                _text(item.get(key)) or ""
                for key in ("cve_id", "title", "name", "description", "threatName")
            )
            match = re.search(r"\bCVE-\d{4}-\d{4,}\b", content, re.IGNORECASE)
            if match:
                cve_id = match.group(0).upper()
    return {"driver_name": driver_name, "sha256": digest, "cve_id": cve_id}


class EDRIntegrationService:
    """Read-only, opt-in API clients for supported endpoint security platforms."""

    def __init__(
        self,
        device_inventory_provider: Optional[Callable[[], Dict[str, Any]]] = None,
    ) -> None:
        self._last_status: Dict[str, Dict[str, Any]] = {}
        self._device_inventory_provider = device_inventory_provider
        self._fingerprint_key = os.urandom(32)

    def _config_fingerprint(self, provider: str, config: ProviderConfig) -> bytes:
        payload = json.dumps(
            [provider, config.enabled, config.values],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._fingerprint_key, payload, hashlib.sha256).digest()

    @staticmethod
    def _provider_config(provider: str) -> ProviderConfig:
        if provider == "defender":
            return _read_config(
                "BYOVD_EDR_MDE_ENABLED",
                {
                    "tenant_id": "MDE_TENANT_ID",
                    "client_id": "MDE_CLIENT_ID",
                    "client_secret": "MDE_CLIENT_SECRET",
                },
            )
        if provider == "crowdstrike":
            return _read_config(
                "BYOVD_EDR_CROWDSTRIKE_ENABLED",
                {
                    "client_id": "CROWDSTRIKE_CLIENT_ID",
                    "client_secret": "CROWDSTRIKE_CLIENT_SECRET",
                    "base_url": "CROWDSTRIKE_BASE_URL",
                },
            )
        if provider == "sentinelone":
            return _read_config(
                "BYOVD_EDR_SENTINELONE_ENABLED",
                {
                    "api_token": "SENTINELONE_API_TOKEN",
                    "base_url": "SENTINELONE_BASE_URL",
                },
            )
        raise EDRIntegrationError("Unsupported EDR provider.")

    def status(self) -> Dict[str, Any]:
        providers = []
        for provider, display_name in PROVIDER_NAMES.items():
            config = self._provider_config(provider)
            last = self._last_status.get(provider, {})
            last_synced_at = None
            if not config.enabled:
                self._last_status.pop(provider, None)
                state = "DISABLED"
                message = "Integration is disabled. Enable it explicitly in the backend environment to allow read-only API requests."
            elif not config.configured:
                self._last_status.pop(provider, None)
                state = "NOT_CONFIGURED"
                message = f"Missing required backend settings: {', '.join(config.missing)}."
            else:
                current_fingerprint = self._config_fingerprint(provider, config)
                matches_config = hmac.compare_digest(
                    last.get("config_fingerprint", b""),
                    current_fingerprint,
                )
                state = last.get("state", "ENABLED") if matches_config else "ENABLED"
                message = last.get("message") if matches_config else None
                message = message or "Enabled and configured. Test the connection by retrieving read-only provider data."
                if matches_config:
                    last_synced_at = last.get("last_synced_at")
            providers.append(
                {
                    "provider": provider,
                    "display_name": display_name,
                    "state": state,
                    "enabled": config.enabled,
                    "configured": config.configured,
                    "connected": state == "CONNECTED",
                    "message": message,
                    "last_synced_at": last_synced_at,
                }
            )
        return {"providers": providers}

    @staticmethod
    def _request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        try:
            response = requests.request(
                method,
                url,
                timeout=REQUEST_TIMEOUT_SECONDS,
                allow_redirects=False,
                **kwargs,
            )
        except requests.Timeout as error:
            raise EDRIntegrationError("The provider request timed out.") from error
        except requests.RequestException as error:
            raise EDRIntegrationError("Could not reach the provider API.") from error

        if 300 <= response.status_code < 400:
            raise EDRIntegrationError("The provider API returned an unexpected redirect.")
        if response.status_code in {401, 403}:
            raise EDRIntegrationError(
                f"Authentication or permission check failed (HTTP {response.status_code})."
            )
        if response.status_code == 429:
            raise EDRIntegrationError("The provider rate limit was reached (HTTP 429).")
        if response.status_code >= 400:
            raise EDRIntegrationError(f"The provider API returned HTTP {response.status_code}.")
        try:
            payload = response.json()
        except ValueError as error:
            raise EDRIntegrationError("The provider returned an invalid JSON response.") from error
        if not isinstance(payload, dict):
            raise EDRIntegrationError("The provider returned an unexpected response format.")
        return payload

    def sync(self, provider: str, limit: int = 50) -> Dict[str, Any]:
        if provider not in PROVIDER_NAMES:
            raise EDRIntegrationError("Unsupported EDR provider.")
        if not 1 <= limit <= MAX_RECORDS:
            raise EDRIntegrationError(f"limit must be between 1 and {MAX_RECORDS}.")
        config = self._provider_config(provider)
        if not config.enabled:
            raise EDRIntegrationError("This integration is disabled. Enable it in the backend environment first.")
        if not config.configured:
            raise EDRIntegrationError(
                f"Integration is not configured. Missing backend settings: {', '.join(config.missing)}."
            )

        config_fingerprint = self._config_fingerprint(provider, config)
        try:
            if provider == "defender":
                devices, alerts, total_devices, total_alerts = self._sync_defender(config.values, limit)
            elif provider == "crowdstrike":
                devices, alerts, total_devices, total_alerts = self._sync_crowdstrike(config.values, limit)
            else:
                devices, alerts, total_devices, total_alerts = self._sync_sentinelone(config.values, limit)
            device_inventory = (
                self._device_inventory_provider()
                if self._device_inventory_provider is not None
                else None
            )
            alerts = correlate_edr_alerts(alerts, device_inventory=device_inventory)
        except EDRIntegrationError as error:
            previous = self._last_status.get(provider, {})
            previous_synced_at = (
                previous.get("last_synced_at")
                if hmac.compare_digest(previous.get("config_fingerprint", b""), config_fingerprint)
                else None
            )
            self._last_status[provider] = {
                "state": "ERROR",
                "message": str(error),
                "last_synced_at": previous_synced_at,
                "config_fingerprint": config_fingerprint,
            }
            raise

        synced_at = datetime.now(timezone.utc).isoformat()
        self._last_status[provider] = {
            "state": "CONNECTED",
            "message": "Read-only provider API request completed successfully.",
            "last_synced_at": synced_at,
            "config_fingerprint": config_fingerprint,
        }
        return {
            "provider": provider,
            "state": "CONNECTED",
            "synced_at": synced_at,
            "devices": devices,
            "alerts": alerts,
            "devices_retrieved": len(devices),
            "alerts_retrieved": len(alerts),
            "truncated": total_devices >= limit or total_alerts >= limit,
            "message": "Read-only provider data retrieved successfully.",
        }

    def _sync_defender(
        self, values: Dict[str, str], limit: int
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], int, int]:
        tenant = values["tenant_id"]
        token_payload = self._request(
            "POST",
            f"https://login.microsoftonline.com/{quote(tenant, safe='.-')}/oauth2/v2.0/token",
            data={
                "client_id": values["client_id"],
                "client_secret": values["client_secret"],
                "scope": "https://api.securitycenter.microsoft.com/.default",
                "grant_type": "client_credentials",
            },
        )
        token = _text(token_payload.get("access_token"))
        if not token:
            raise EDRIntegrationError("Microsoft identity did not return an access token.")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        root = "https://api.securitycenter.microsoft.com/api"
        device_payload = self._request(
            "GET", f"{root}/machines?{urlencode({'$top': limit})}", headers=headers
        )
        alert_payload = self._request(
            "GET", f"{root}/alerts?{urlencode({'$top': limit})}", headers=headers
        )
        raw_devices = _records(device_payload, "value")
        raw_alerts = _records(alert_payload, "value")
        devices = [
            {
                "id": _text(row.get("id")),
                "name": _text(row.get("computerDnsName")),
                "platform": _text(row.get("osPlatform")),
                "health": _text(row.get("healthStatus")),
                "last_seen": _text(row.get("lastSeen")),
            }
            for row in raw_devices
        ]
        alerts = [
            {
                "id": _text(row.get("id")),
                "title": _text(row.get("title")),
                "severity": _text(row.get("severity")),
                "status": _text(row.get("status")),
                "device_id": _text(row.get("machineId")),
                "created_at": _text(row.get("alertCreationTime")),
                "description": _text(row.get("description")),
                **_driver_observables(row),
            }
            for row in raw_alerts
        ]
        return devices, alerts, len(raw_devices), len(raw_alerts)

    def _sync_crowdstrike(
        self, values: Dict[str, str], limit: int
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], int, int]:
        root = _valid_https_base_url(values["base_url"], "CrowdStrike")
        token_payload = self._request(
            "POST",
            f"{root}/oauth2/token",
            data={
                "client_id": values["client_id"],
                "client_secret": values["client_secret"],
            },
        )
        token = _text(token_payload.get("access_token"))
        if not token:
            raise EDRIntegrationError("CrowdStrike did not return an access token.")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        query = urlencode({"limit": limit})
        device_ids = _values(
            self._request("GET", f"{root}/devices/queries/devices/v1?{query}", headers=headers),
            "resources",
        )
        alert_ids = _values(
            self._request("GET", f"{root}/alerts/queries/alerts/v1?{query}", headers=headers),
            "resources",
        )
        device_payload = self._request(
            "GET",
            f"{root}/devices/entities/devices/v2?{urlencode([('ids', str(item)) for item in device_ids if _text(item)])}",
            headers=headers,
        ) if device_ids else {}
        alert_payload = self._request(
            "GET",
            f"{root}/alerts/entities/alerts/v2?{urlencode([('ids', str(item)) for item in alert_ids if _text(item)])}",
            headers=headers,
        ) if alert_ids else {}
        raw_devices = _records(device_payload, "resources")
        raw_alerts = _records(alert_payload, "resources")
        devices = [
            {
                "id": _text(row.get("device_id")),
                "name": _text(row.get("hostname")),
                "platform": _text(row.get("platform_name")),
                "health": _text(row.get("status")),
                "last_seen": _text(row.get("last_seen")),
            }
            for row in raw_devices
        ]
        alerts = [
            {
                "id": _text(row.get("composite_id")),
                "title": _text(row.get("name")),
                "severity": _text(row.get("severity")),
                "status": _text(row.get("status")),
                "device_id": _text(row.get("device", {}).get("device_id") if isinstance(row.get("device"), dict) else None),
                "created_at": _text(row.get("created_timestamp")),
                "description": _text(row.get("description")),
                **_driver_observables(row, row.get("behaviors")),
            }
            for row in raw_alerts
        ]
        return devices, alerts, len(device_ids), len(alert_ids)

    def _sync_sentinelone(
        self, values: Dict[str, str], limit: int
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], int, int]:
        root = _valid_https_base_url(values["base_url"], "SentinelOne")
        headers = {"Authorization": f"ApiToken {values['api_token']}", "Accept": "application/json"}
        query = urlencode({"limit": limit})
        device_payload = self._request(
            "GET", f"{root}/web/api/v2.1/agents?{query}", headers=headers
        )
        alert_payload = self._request(
            "GET", f"{root}/web/api/v2.1/threats?{query}", headers=headers
        )
        raw_devices = _records(device_payload, "data")
        raw_alerts = _records(alert_payload, "data")
        devices = [
            {
                "id": _text(row.get("id")),
                "name": _text(row.get("computerName")),
                "platform": _text(row.get("osType")),
                "health": _text(row.get("networkStatus")),
                "last_seen": _text(row.get("lastActiveDate")),
            }
            for row in raw_devices
        ]
        alerts = [
            {
                "id": _text(row.get("id")),
                "title": _text(row.get("threatName")),
                "severity": _text(row.get("severity")),
                "status": _text(row.get("mitigationStatus")),
                "device_id": _text(row.get("agentId")),
                "created_at": _text(row.get("createdAt")),
                "description": _text(row.get("description")),
                **_driver_observables(row),
            }
            for row in raw_alerts
        ]
        return devices, alerts, len(raw_devices), len(raw_alerts)


edr_integration_service = EDRIntegrationService(device_driver_inventory_service.get_inventory)
