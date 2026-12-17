from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import re
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

import requests

from monitoring.config import MonitorConfig


SUPPORTED_PROVIDERS = {"splunk", "elastic", "sentinel"}
REQUEST_TIMEOUT_SECONDS = 20
_SAFE_INDEX = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")


class SIEMIntegrationError(RuntimeError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_enabled() -> bool:
    return os.getenv("BYOVD_SIEM_ENABLED", "").strip().casefold() in {"1", "true", "yes", "on"}


def _provider_config() -> tuple[Optional[str], Dict[str, str], List[str]]:
    provider = os.getenv("BYOVD_SIEM_PROVIDER", "").strip().casefold()
    if not provider:
        return None, {}, ["BYOVD_SIEM_PROVIDER"]
    if provider not in SUPPORTED_PROVIDERS:
        return provider, {}, ["BYOVD_SIEM_PROVIDER must be splunk, elastic, or sentinel"]
    if provider == "splunk":
        env_keys = {
            "url": "SPLUNK_HEC_URL",
            "token": "SPLUNK_HEC_TOKEN",
            "index": "SPLUNK_HEC_INDEX",
        }
    elif provider == "elastic":
        env_keys = {
            "url": "ELASTIC_URL",
            "api_key": "ELASTIC_API_KEY",
            "index": "ELASTIC_INDEX",
        }
    else:
        env_keys = {
            "url": "SENTINEL_DCR_ENDPOINT",
            "rule_id": "SENTINEL_DCR_IMMUTABLE_ID",
            "stream": "SENTINEL_DCR_STREAM",
            "tenant_id": "SENTINEL_DCR_TENANT_ID",
            "client_id": "SENTINEL_DCR_CLIENT_ID",
            "client_secret": "SENTINEL_DCR_CLIENT_SECRET",
        }
    values = {key: os.getenv(env_name, "").strip() for key, env_name in env_keys.items()}
    missing = [env_keys[key] for key, value in values.items() if not value]
    return provider, values, missing


def _https_url(value: str, label: str) -> str:
    parsed = urlparse(value)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise SIEMIntegrationError(f"{label} endpoint must be an HTTPS URL without embedded credentials.")
    return value.rstrip("/")


def _safe_string(value: Any, max_length: int = 500) -> Optional[str]:
    if value is None:
        return None
    text = " ".join(str(value).split())
    return text[:max_length] or None


class SIEMIntegrationService:
    """Optional SIEM delivery of explicitly selected, minimized local alerts."""

    def __init__(self, state_dir: Optional[Path] = None) -> None:
        config = MonitorConfig.from_env()
        self.state_dir = Path(state_dir or config.state_dir)
        self.delivery_file = self.state_dir / "siem_deliveries.json"
        self.lock_file = self.state_dir / "siem_deliveries.lock"
        self._lock = threading.RLock()
        self._status_key = os.urandom(32)
        self._last_status: Dict[str, Any] = {}

    def _config_fingerprint(self, provider: str, values: Dict[str, str]) -> bytes:
        payload = json.dumps(
            [provider, values],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._status_key, payload, hashlib.sha256).digest()

    @contextmanager
    def _process_lock(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(str(self.lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        except OSError as error:
            raise SIEMIntegrationError("Could not create the SIEM delivery lock file.") from error
        try:
            if os.name == "nt":
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            os.close(fd)
            if error.errno in {errno.EACCES, errno.EAGAIN, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)} or getattr(error, "winerror", None) in {32, 33}:
                raise SIEMIntegrationError("Another SIEM delivery is in progress; retry after it completes.") from error
            raise SIEMIntegrationError("Could not acquire the SIEM delivery lock.") from error
        try:
            yield
        finally:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read_deliveries(self) -> List[Dict[str, Any]]:
        if not self.delivery_file.exists():
            return []
        try:
            data = json.loads(self.delivery_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise SIEMIntegrationError("The local SIEM delivery history could not be read.") from error
        if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
            raise SIEMIntegrationError("The local SIEM delivery history has an invalid format.")
        return data

    def _write_deliveries(self, records: List[Dict[str, Any]]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.delivery_file.with_name(f"{self.delivery_file.name}.{threading.get_ident()}.tmp")
        try:
            temporary.write_text(json.dumps(records, indent=2), encoding="utf-8")
            temporary.replace(self.delivery_file)
        except OSError as error:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise SIEMIntegrationError("Could not persist SIEM delivery status.") from error

    def status(self) -> Dict[str, Any]:
        enabled = _is_enabled()
        provider, _values, missing = _provider_config()
        records = self._read_deliveries()
        provider_records = [row for row in records if row.get("provider") == provider]
        if not enabled:
            self._last_status.clear()
            state = "DISABLED"
            message = "External SIEM delivery is disabled. Enable it explicitly in the backend environment."
        elif missing:
            self._last_status.clear()
            state = "NOT_CONFIGURED"
            message = f"Missing required backend settings: {', '.join(missing)}."
        else:
            current_fingerprint = self._config_fingerprint(provider or "", _values)
            matches_config = (
                self._last_status.get("provider") == provider
                and hmac.compare_digest(
                    self._last_status.get("config_fingerprint", b""),
                    current_fingerprint,
                )
            )
            state = self._last_status.get("state", "ENABLED") if matches_config else "ENABLED"
            message = (
                self._last_status.get("message")
                if matches_config
                else "Enabled and configured. A real connection is confirmed only when an analyst forwards an alert."
            )
        pending_or_failed = sum(1 for row in records if row.get("status") in {"PENDING", "FAILED"})
        last_delivery = next(
            (row.get("updated_at") for row in reversed(provider_records) if row.get("status") == "DELIVERED"),
            None,
        )
        return {
            "enabled": enabled,
            "configured": not missing and provider in SUPPORTED_PROVIDERS,
            "provider": provider if provider in SUPPORTED_PROVIDERS else None,
            "state": state,
            "message": message,
            "last_delivery_at": last_delivery,
            "pending_or_failed": pending_or_failed,
        }

    @staticmethod
    def _event(alert: Dict[str, Any], delivery_id: str) -> Dict[str, Any]:
        evidence = []
        for item in (
            alert.get("evidence", [])[:20]
            if isinstance(alert.get("evidence"), list)
            else []
        ):
            if not isinstance(item, dict):
                continue
            source_file = item.get("source_file")
            evidence.append(
                {
                    "type": _safe_string(item.get("type")),
                    "source": _safe_string(item.get("source")),
                    "source_file": _safe_string(
                        str(source_file).replace("\\", "/").rsplit("/", 1)[-1], 260
                    ) if source_file else None,
                }
            )
        sha256 = _safe_string(alert.get("sha256"), 64)
        if sha256 and not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
            sha256 = None
        return {
            "event": {
                "id": delivery_id,
                "dataset": "byovd.security_alert",
                "created": _safe_string(alert.get("detected_at"), 64),
                "severity": _safe_string(alert.get("severity"), 32),
                "title": _safe_string(alert.get("title")),
                "category": _safe_string(alert.get("category"), 100),
                "status": _safe_string(alert.get("status"), 32),
                "driver": {
                    "name": _safe_string(alert.get("driver_name"), 260),
                    "sha256": sha256,
                },
                "cve": _safe_string(alert.get("cve_id"), 32),
                "risk": _safe_string(alert.get("risk_level"), 32),
                "evidence": evidence,
                "source_run_id": _safe_string(alert.get("source_run_id"), 128),
            }
        }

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
            raise SIEMIntegrationError("SIEM delivery timed out. Retry using the same alert to avoid duplicate IDs.") from error
        except requests.RequestException as error:
            raise SIEMIntegrationError("Could not reach the configured SIEM endpoint.") from error
        if 300 <= response.status_code < 400:
            raise SIEMIntegrationError("SIEM endpoint returned an unexpected redirect.")
        if response.status_code in {401, 403}:
            raise SIEMIntegrationError(f"SIEM authentication or permission check failed (HTTP {response.status_code}).")
        if response.status_code == 429:
            raise SIEMIntegrationError("SIEM rate limit reached (HTTP 429); retry later.")
        if response.status_code >= 400:
            raise SIEMIntegrationError(f"SIEM endpoint returned HTTP {response.status_code}.")
        try:
            body = response.json()
        except ValueError:
            body = {}
        return body if isinstance(body, dict) else {}

    def _deliver(self, provider: str, values: Dict[str, str], event: Dict[str, Any]) -> Optional[str]:
        event_data = event["event"]
        event_id = str(event_data["id"])
        if provider == "splunk":
            url = _https_url(values["url"], "Splunk HEC")
            if not _SAFE_INDEX.fullmatch(values["index"].casefold()):
                raise SIEMIntegrationError("SPLUNK_HEC_INDEX must be a valid index name.")
            result = self._request(
                "POST",
                url,
                headers={"Authorization": f"Splunk {values['token']}"},
                json={
                    "event": event_data,
                    "sourcetype": "_json",
                    "source": "BYOVD Research",
                    "index": values["index"],
                },
            )
            if result.get("code") != 0:
                raise SIEMIntegrationError("Splunk HEC rejected the event.")
            return _safe_string(result.get("ackId"), 128)

        if provider == "elastic":
            root = _https_url(values["url"], "Elastic")
            index = values["index"].casefold()
            if not _SAFE_INDEX.fullmatch(index):
                raise SIEMIntegrationError("ELASTIC_INDEX must be a valid lowercase index name.")
            url = f"{root}/{quote(index, safe='._-')}/_doc/{quote(event_id, safe='')}"
            result = self._request(
                "PUT",
                url,
                headers={"Authorization": f"ApiKey {values['api_key']}"},
                json=event_data,
            )
            if result.get("result") not in {"created", "updated"} or not result.get("_id"):
                raise SIEMIntegrationError("Elastic did not confirm indexing the event.")
            return _safe_string(result.get("_id"), 128)

        endpoint = _https_url(values["url"], "Microsoft Sentinel DCR")
        tenant = quote(values["tenant_id"], safe=".-")
        token_payload = self._request(
            "POST",
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            data={
                "client_id": values["client_id"],
                "client_secret": values["client_secret"],
                "scope": "https://monitor.azure.com/.default",
                "grant_type": "client_credentials",
            },
        )
        token = _safe_string(token_payload.get("access_token"))
        if not token:
            raise SIEMIntegrationError("Microsoft identity did not return an access token.")
        path = (
            f"{endpoint}/dataCollectionRules/{quote(values['rule_id'], safe='')}"
            f"/streams/{quote(values['stream'], safe='')}"
        )
        url = f"{path}?api-version=2023-01-01"
        result = self._request(
            "POST",
            url,
            headers={"Authorization": f"Bearer {token}"},
            json=[event_data],
        )
        return _safe_string(result.get("id"), 128)

    def forward(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock, self._process_lock():
            return self._forward_locked(alert)

    def _forward_locked(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        if not _is_enabled():
            raise SIEMIntegrationError("SIEM forwarding is disabled; enable it in the backend environment first.")
        provider, values, missing = _provider_config()
        if provider not in SUPPORTED_PROVIDERS:
            raise SIEMIntegrationError("Set BYOVD_SIEM_PROVIDER to splunk, elastic, or sentinel.")
        if missing:
            raise SIEMIntegrationError(f"SIEM forwarding is not configured. Missing settings: {', '.join(missing)}.")
        alert_id = str(alert.get("alert_id") or "").strip()
        if not alert_id:
            raise SIEMIntegrationError("The selected alert has no valid identifier.")
        delivery_id = hashlib.sha256(f"{provider}:{alert_id}".encode("utf-8")).hexdigest()

        records = self._read_deliveries()
        existing = next(
            (record for record in records if record.get("delivery_id") == delivery_id),
            None,
        )
        if existing and existing.get("status") == "DELIVERED":
            return {**existing, "message": "This alert was already delivered; no duplicate was sent."}
        now = _utc_now()
        attempts = int(existing.get("attempts", 0)) + 1 if existing else 1
        record: Dict[str, Any] = {
            "delivery_id": delivery_id,
            "alert_id": alert_id,
            "provider": provider,
            "status": "PENDING",
            "attempts": attempts,
            "created_at": existing.get("created_at", now) if existing else now,
            "updated_at": now,
            "message": "Delivery requested by an analyst.",
            "external_id": None,
        }
        if existing:
            records.remove(existing)
        records.append(record)
        self._write_deliveries(records)

        try:
            external_id = self._deliver(provider, values, self._event(alert, delivery_id))
        except SIEMIntegrationError as error:
            self._last_status = {
                "provider": provider,
                "config_fingerprint": self._config_fingerprint(provider, values),
                "state": "ERROR",
                "message": str(error),
            }
            records = self._read_deliveries()
            for item in records:
                if item.get("delivery_id") == delivery_id:
                    item.update({"status": "FAILED", "updated_at": _utc_now(), "message": str(error)})
            self._write_deliveries(records)
            raise

        records = self._read_deliveries()
        for item in records:
            if item.get("delivery_id") == delivery_id:
                item.update(
                    {
                        "status": "DELIVERED",
                        "updated_at": _utc_now(),
                        "message": "SIEM endpoint accepted the event.",
                        "external_id": external_id,
                    }
                )
                record = item
        self._write_deliveries(records)
        self._last_status = {
            "provider": provider,
            "config_fingerprint": self._config_fingerprint(provider, values),
            "state": "CONNECTED",
            "message": "The configured SIEM accepted the most recent alert delivery.",
        }
        return dict(record)

    def history(self, limit: int = 50) -> Dict[str, Any]:
        if not 1 <= limit <= 200:
            raise SIEMIntegrationError("limit must be between 1 and 200.")
        records = self._read_deliveries()
        records.reverse()
        return {"items": records[:limit], "total": len(records)}


siem_integration_service = SIEMIntegrationService()
