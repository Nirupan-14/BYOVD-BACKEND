from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.main import app
from app.services.edr_integrations import EDRIntegrationError, EDRIntegrationService


@pytest.fixture
def service() -> EDRIntegrationService:
    return EDRIntegrationService()


def _set_enabled(monkeypatch: pytest.MonkeyPatch, provider: str) -> None:
    keys = {
        "defender": "BYOVD_EDR_MDE_ENABLED",
        "crowdstrike": "BYOVD_EDR_CROWDSTRIKE_ENABLED",
        "sentinelone": "BYOVD_EDR_SENTINELONE_ENABLED",
    }
    monkeypatch.setenv(keys[provider], "true")


def test_status_is_not_connected_without_opt_in_or_credentials(
    service: EDRIntegrationService, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BYOVD_EDR_MDE_ENABLED", raising=False)
    monkeypatch.delenv("MDE_TENANT_ID", raising=False)
    status = service.status()
    defender = next(item for item in status["providers"] if item["provider"] == "defender")
    assert defender["state"] == "DISABLED"
    assert defender["connected"] is False

    _set_enabled(monkeypatch, "defender")
    defender = next(item for item in service.status()["providers"] if item["provider"] == "defender")
    assert defender["state"] == "NOT_CONFIGURED"


def test_defender_sync_uses_read_only_endpoints_and_hides_credentials(
    service: EDRIntegrationService, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_enabled(monkeypatch, "defender")
    secret = "local-test-secret"
    monkeypatch.setenv("MDE_TENANT_ID", "tenant-id")
    monkeypatch.setenv("MDE_CLIENT_ID", "client-id")
    monkeypatch.setenv("MDE_CLIENT_SECRET", secret)
    calls: list[tuple[str, str, Dict[str, Any]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        calls.append((method, url, kwargs))
        if url.endswith("/token"):
            return {"access_token": "temporary-access-token"}
        if "/machines?" in url:
            return {
                "value": [
                    {
                        "id": "device-1",
                        "computerDnsName": "host.example",
                        "osPlatform": "Windows 11",
                        "healthStatus": "Active",
                        "lastSeen": "2026-01-01T00:00:00Z",
                    }
                ]
            }
        return {
            "value": [
                {
                    "id": "alert-1",
                    "title": "Driver alert",
                    "severity": "High",
                    "status": "New",
                    "machineId": "device-1",
                    "alertCreationTime": "2026-01-01T00:00:00Z",
                }
            ]
        }

    monkeypatch.setattr(service, "_request", fake_request)
    result = service.sync("defender", limit=10)

    assert result["state"] == "CONNECTED"
    assert result["devices"][0]["name"] == "host.example"
    assert result["alerts"][0]["device_id"] == "device-1"
    assert result["alerts"][0]["correlation"]["status"] == "INSUFFICIENT_ALERT_EVIDENCE"
    defender = next(item for item in service.status()["providers"] if item["provider"] == "defender")
    assert defender["state"] == "CONNECTED"
    assert defender["connected"] is True
    assert [method for method, _, _ in calls] == ["POST", "GET", "GET"]
    assert calls[1][2]["headers"]["Authorization"] == "Bearer temporary-access-token"
    assert secret not in repr(result)
    monkeypatch.setenv("MDE_CLIENT_SECRET", "rotated-secret")
    defender = next(item for item in service.status()["providers"] if item["provider"] == "defender")
    assert defender["state"] == "ENABLED"
    assert defender["connected"] is False
    assert defender["last_synced_at"] is None


def test_crowdstrike_sync_resolves_alert_and_device_ids(
    service: EDRIntegrationService, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_enabled(monkeypatch, "crowdstrike")
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "client")
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_SECRET", "secret")
    monkeypatch.setenv("CROWDSTRIKE_BASE_URL", "https://api.crowdstrike.example")
    calls: list[tuple[str, str, Dict[str, Any]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        calls.append((method, url, kwargs))
        if url.endswith("/oauth2/token"):
            return {"access_token": "token"}
        if "/devices/queries/" in url:
            return {"resources": ["device-1"]}
        if "/alerts/queries/" in url:
            return {"resources": ["alert-1"]}
        if "/devices/entities/" in url:
            return {"resources": [{"device_id": "device-1", "hostname": "falcon-host"}]}
        if "/alerts/entities/" in url:
            return {"resources": [{"composite_id": "alert-1", "name": "Driver detection"}]}
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(service, "_request", fake_request)
    result = service.sync("crowdstrike")
    assert result["devices"][0]["name"] == "falcon-host"
    assert result["alerts"][0]["title"] == "Driver detection"
    assert [method for method, _, _ in calls] == ["POST", "GET", "GET", "GET", "GET"]
    assert all(call[2]["headers"]["Authorization"] == "Bearer token" for call in calls[1:])


def test_sentinelone_sync_retrieves_agent_and_threat_records(
    service: EDRIntegrationService, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_enabled(monkeypatch, "sentinelone")
    monkeypatch.setenv("SENTINELONE_API_TOKEN", "secret")
    monkeypatch.setenv("SENTINELONE_BASE_URL", "https://tenant.sentinelone.example")
    calls: list[tuple[str, str, Dict[str, Any]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        calls.append((method, url, kwargs))
        if "/agents?" in url:
            return {"data": [{"id": "agent-1", "computerName": "s1-host"}]}
        return {"data": [{"id": "threat-1", "threatName": "Driver finding"}]}

    monkeypatch.setattr(service, "_request", fake_request)
    result = service.sync("sentinelone")
    assert result["devices"][0]["name"] == "s1-host"
    assert result["alerts"][0]["title"] == "Driver finding"
    assert [method for method, _, _ in calls] == ["GET", "GET"]
    assert all(call[2]["headers"]["Authorization"] == "ApiToken secret" for call in calls)
    assert "secret" not in repr(result)


def test_disabled_and_invalid_provider_sync_fail_clearly(
    service: EDRIntegrationService, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(EDRIntegrationError, match="disabled"):
        service.sync("defender")
    with pytest.raises(EDRIntegrationError, match="Unsupported"):
        service.sync("not-a-provider")


def test_edr_auth_failure_is_visible_and_provider_is_not_marked_connected(
    service: EDRIntegrationService, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_enabled(monkeypatch, "defender")
    monkeypatch.setenv("MDE_TENANT_ID", "tenant")
    monkeypatch.setenv("MDE_CLIENT_ID", "client")
    monkeypatch.setenv("MDE_CLIENT_SECRET", "local-secret")

    def fail_request(method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        raise EDRIntegrationError("Authentication or permission check failed (HTTP 401).")

    monkeypatch.setattr(service, "_request", fail_request)
    with pytest.raises(EDRIntegrationError, match="HTTP 401"):
        service.sync("defender")
    defender = next(item for item in service.status()["providers"] if item["provider"] == "defender")
    assert defender["state"] == "ERROR"
    assert defender["connected"] is False
    assert "local-secret" not in repr(service.status())


def test_edr_api_exposes_provider_status_without_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BYOVD_EDR_MDE_ENABLED", "true")
    monkeypatch.setenv("MDE_TENANT_ID", "tenant")
    monkeypatch.setenv("MDE_CLIENT_ID", "client")
    monkeypatch.setenv("MDE_CLIENT_SECRET", "never-return-this")
    with TestClient(app) as client:
        response = client.get("/api/integrations/edr/status")
    assert response.status_code == 200
    assert "never-return-this" not in response.text
    defender = next(item for item in response.json()["providers"] if item["provider"] == "defender")
    assert defender["state"] == "ENABLED"


def test_edr_rejects_redirects_without_following_them(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Dict[str, Any]] = []

    class RedirectResponse:
        status_code = 302

    def fake_request(method: str, url: str, **kwargs: Any) -> RedirectResponse:
        calls.append(kwargs)
        return RedirectResponse()

    monkeypatch.setattr("app.services.edr_integrations.requests.request", fake_request)
    with pytest.raises(EDRIntegrationError, match="redirect"):
        EDRIntegrationService._request("GET", "https://provider.example/api")
    assert calls[0]["allow_redirects"] is False
