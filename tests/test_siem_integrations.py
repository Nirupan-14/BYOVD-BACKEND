from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.siem_integrations import SIEMIntegrationError, SIEMIntegrationService


def _alert() -> Dict[str, Any]:
    return {
        "alert_id": "ALRT-1234",
        "category": "driver_cve",
        "severity": "high",
        "status": "open",
        "title": "Potential driver vulnerability",
        "explanation": "A verified evidence signal requires review.",
        "driver_name": "sample.sys",
        "sha256": "a" * 64,
        "cve_id": "CVE-2025-1234",
        "source_file": r"C:\research\private\driver_level_results.csv",
        "source_run_id": "run-123",
        "detected_at": "2025-12-01T00:00:00Z",
        "evidence": [{"type": "cve", "source": "driver_level", "source_file": r"C:\research\private\driver_level_results.csv"}],
    }


def _configure(monkeypatch: pytest.MonkeyPatch, provider: str) -> None:
    monkeypatch.setenv("BYOVD_SIEM_ENABLED", "true")
    monkeypatch.setenv("BYOVD_SIEM_PROVIDER", provider)
    if provider == "splunk":
        monkeypatch.setenv("SPLUNK_HEC_URL", "https://splunk.example:8088/services/collector/event")
        monkeypatch.setenv("SPLUNK_HEC_TOKEN", "splunk-secret")
        monkeypatch.setenv("SPLUNK_HEC_INDEX", "byovd")
    elif provider == "elastic":
        monkeypatch.setenv("ELASTIC_URL", "https://elastic.example")
        monkeypatch.setenv("ELASTIC_API_KEY", "elastic-secret")
        monkeypatch.setenv("ELASTIC_INDEX", "byovd-alerts")
    else:
        monkeypatch.setenv("SENTINEL_DCR_ENDPOINT", "https://dcr.example")
        monkeypatch.setenv("SENTINEL_DCR_IMMUTABLE_ID", "dcr-123")
        monkeypatch.setenv("SENTINEL_DCR_STREAM", "Custom-Byovd_CL")
        monkeypatch.setenv("SENTINEL_DCR_TENANT_ID", "tenant-id")
        monkeypatch.setenv("SENTINEL_DCR_CLIENT_ID", "client-id")
        monkeypatch.setenv("SENTINEL_DCR_CLIENT_SECRET", "sentinel-secret")


def test_siem_requires_explicit_opt_in_and_keeps_unconfigured_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BYOVD_SIEM_ENABLED", raising=False)
    service = SIEMIntegrationService(state_dir=tmp_path)
    assert service.status()["state"] == "DISABLED"
    with pytest.raises(SIEMIntegrationError, match="disabled"):
        service.forward(_alert())

    monkeypatch.setenv("BYOVD_SIEM_ENABLED", "true")
    monkeypatch.setenv("BYOVD_SIEM_PROVIDER", "splunk")
    monkeypatch.delenv("SPLUNK_HEC_TOKEN", raising=False)
    assert service.status()["state"] == "NOT_CONFIGURED"


def test_splunk_delivery_is_minimized_and_success_is_not_sent_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(monkeypatch, "splunk")
    service = SIEMIntegrationService(state_dir=tmp_path)
    assert service.status()["state"] == "ENABLED"
    calls: list[tuple[str, str, Dict[str, Any]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        calls.append((method, url, kwargs))
        return {"code": 0, "ackId": "ack-1"}

    monkeypatch.setattr(service, "_request", fake_request)
    first = service.forward(_alert())
    second = service.forward(_alert())
    assert first["status"] == "DELIVERED"
    assert service.status()["state"] == "CONNECTED"
    assert second["message"].startswith("This alert was already delivered")
    assert len(calls) == 1
    event = calls[0][2]["json"]["event"]
    assert event["driver"]["sha256"] == "a" * 64
    assert event["evidence"][0]["source_file"] == "driver_level_results.csv"
    assert "private" not in repr(calls[0][2]["json"])
    assert calls[0][2]["headers"]["Authorization"] == "Splunk splunk-secret"
    assert "splunk-secret" not in repr(service.status())
    assert SIEMIntegrationService(state_dir=tmp_path).status()["state"] == "ENABLED"
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "rotated-splunk-secret")
    assert service.status()["state"] == "ENABLED"


def test_elastic_uses_stable_document_id_for_retry_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(monkeypatch, "elastic")
    service = SIEMIntegrationService(state_dir=tmp_path)
    calls: list[tuple[str, str, Dict[str, Any]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        calls.append((method, url, kwargs))
        return {"_id": url.rsplit("/", 1)[-1], "result": "created"}

    monkeypatch.setattr(service, "_request", fake_request)
    result = service.forward(_alert())
    assert result["provider"] == "elastic"
    assert service.status()["state"] == "CONNECTED"
    assert calls[0][0] == "PUT"
    assert "/byovd-alerts/_doc/" in calls[0][1]
    assert calls[0][2]["headers"]["Authorization"] == "ApiKey elastic-secret"


def test_sentinel_delivery_uses_configured_stream_and_bearer_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(monkeypatch, "sentinel")
    service = SIEMIntegrationService(state_dir=tmp_path)
    calls: list[tuple[str, str, Dict[str, Any]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        calls.append((method, url, kwargs))
        if url.endswith("/token"):
            return {"access_token": "temporary-sentinel-token"}
        return {}

    monkeypatch.setattr(service, "_request", fake_request)
    service.forward(_alert())
    assert len(calls) == 2
    assert "/oauth2/v2.0/token" in calls[0][1]
    assert calls[0][2]["data"]["scope"] == "https://monitor.azure.com/.default"
    assert "/dataCollectionRules/dcr-123/streams/Custom-Byovd_CL?api-version=" in calls[1][1]
    assert calls[1][2]["headers"]["Authorization"] == "Bearer temporary-sentinel-token"
    assert isinstance(calls[1][2]["json"], list)
    assert "sentinel-secret" not in repr(service.status())


def test_failed_delivery_can_be_retried_with_same_event_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(monkeypatch, "elastic")
    service = SIEMIntegrationService(state_dir=tmp_path)
    ids: list[str] = []
    should_fail = True

    def fake_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        nonlocal should_fail
        ids.append(url.rsplit("/", 1)[-1])
        if should_fail:
            should_fail = False
            raise SIEMIntegrationError("SIEM endpoint returned HTTP 503.")
        return {"_id": ids[-1], "result": "updated"}

    monkeypatch.setattr(service, "_request", fake_request)
    with pytest.raises(SIEMIntegrationError, match="503"):
        service.forward(_alert())
    assert service.history()["items"][0]["status"] == "FAILED"
    assert service.status()["state"] == "ERROR"
    retried = service.forward(_alert())
    assert retried["status"] == "DELIVERED"
    assert service.status()["state"] == "CONNECTED"
    assert retried["attempts"] == 2
    assert ids[0] == ids[1]


def test_siem_rejects_non_https_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure(monkeypatch, "splunk")
    monkeypatch.setenv("SPLUNK_HEC_URL", "http://splunk.example/services/collector/event")
    service = SIEMIntegrationService(state_dir=tmp_path)
    with pytest.raises(SIEMIntegrationError, match="HTTPS"):
        service.forward(_alert())


def test_siem_rejects_redirects_without_following_them(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Dict[str, Any]] = []

    class RedirectResponse:
        status_code = 302

    def fake_request(method: str, url: str, **kwargs: Any) -> RedirectResponse:
        calls.append(kwargs)
        return RedirectResponse()

    monkeypatch.setattr("app.services.siem_integrations.requests.request", fake_request)
    with pytest.raises(SIEMIntegrationError, match="redirect"):
        SIEMIntegrationService._request("POST", "https://siem.example/ingest")
    assert calls[0]["allow_redirects"] is False
