from __future__ import annotations

from typing import Any, Dict, List


class NotificationService:
    """In-dashboard notification interface.

    Designed so email/SIEM/webhook providers can be added later without
    changing alert generation logic.
    """

    def __init__(self) -> None:
        self._notifications: List[Dict[str, Any]] = []

    def notify(self, alert: Dict[str, Any], event: str) -> Dict[str, Any]:
        note = {
            "event": event,
            "alert_id": alert.get("alert_id"),
            "severity": alert.get("severity"),
            "category": alert.get("category"),
            "title": alert.get("title"),
            "driver_name": alert.get("driver_name"),
            "cve_id": alert.get("cve_id"),
            "timestamp": alert.get("last_detected_at") or alert.get("detected_at"),
            "channel": "in_dashboard",
        }
        self._notifications.insert(0, note)
        self._notifications = self._notifications[:200]
        return note

    def list_notifications(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self._notifications[: max(1, min(limit, 200))]


notification_service = NotificationService()
