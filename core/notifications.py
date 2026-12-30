"""Deduplicated threshold and security/VPN event notification evaluator."""

from __future__ import annotations

import time
from dataclasses import dataclass

from core.database import Database
from core.system_monitor import SystemSnapshot


@dataclass
class AlertNotification:
    key: str
    title: str
    message: str
    severity: str  # "info", "warning", "critical"
    timestamp: float


class NotificationManager:
    """Evaluates meaningful system events with cooldown deduplication to avoid spam."""

    def __init__(self, db: Database | None = None, cooldown_sec: float = 180.0) -> None:
        self.db = db
        self.cooldown_sec = cooldown_sec
        self._last_sent: dict[str, float] = {}
        self._was_vpn_connected: bool = False
        self.history: list[AlertNotification] = []

    def _enabled(self, setting_key: str) -> bool:
        if not self.db:
            return True
        return self.db.get_bool("notifications_enabled", True) and self.db.get_bool(setting_key, True)

    def _emit(self, key: str, title: str, message: str, severity: str = "warning") -> AlertNotification | None:
        now = time.monotonic()
        last = self._last_sent.get(key)
        if last is not None and (now - last) < self.cooldown_sec:
            return None
        self._last_sent[key] = now
        note = AlertNotification(
            key=key,
            title=title,
            message=message,
            severity=severity,
            timestamp=time.time(),
        )
        self.history.insert(0, note)
        self.history = self.history[:50]
        return note

    def evaluate_snapshot(self, snap: SystemSnapshot) -> list[AlertNotification]:
        """Check CPU, RAM, and Disk usage against user-configured thresholds."""
        alerts: list[AlertNotification] = []
        cpu_thresh = self.db.get_int("cpu_alert_threshold", 90) if self.db else 90
        ram_thresh = self.db.get_int("ram_alert_threshold", 88) if self.db else 88
        disk_thresh = self.db.get_int("disk_alert_threshold", 90) if self.db else 90

        if self._enabled("notify_high_cpu") and snap.cpu_percent >= cpu_thresh:
            n = self._emit(
                "high_cpu",
                "High CPU Usage",
                f"CPU utilization reached {snap.cpu_percent:.0f}% (threshold {cpu_thresh}%).",
                "warning",
            )
            if n:
                alerts.append(n)

        if self._enabled("notify_high_ram") and snap.ram_percent >= ram_thresh:
            n = self._emit(
                "high_ram",
                "High Memory Usage",
                f"RAM consumption reached {snap.ram_percent:.0f}% (threshold {ram_thresh}%).",
                "warning",
            )
            if n:
                alerts.append(n)

        if self._enabled("notify_low_disk") and snap.primary_disk_percent >= disk_thresh:
            n = self._emit(
                "low_disk",
                "Low Storage Space",
                f"Primary drive is {snap.primary_disk_percent:.0f}% full. Consider running Junk Cleaner.",
                "critical" if snap.primary_disk_percent >= 95 else "warning",
            )
            if n:
                alerts.append(n)

        return alerts

    def notify_vpn_state(self, connected: bool) -> AlertNotification | None:
        note: AlertNotification | None = None
        if self._was_vpn_connected and not connected and self._enabled("notify_vpn"):
            note = self._emit(
                "vpn_disconnected",
                "VPN Disconnected",
                "Your VPN tunnel disconnected. Traffic is no longer routed through the tunnel.",
                "critical",
            )
        self._was_vpn_connected = connected
        return note

    def notify_new_startup(self, names: list[str]) -> AlertNotification | None:
        if not names or not self._enabled("notify_startup"):
            return None
        preview = ", ".join(names[:3])
        return self._emit(
            f"startup_new_{preview}",
            "New Startup Application Detected",
            f"Detected {len(names)} new startup item(s): {preview}.",
            "info",
        )

    def notify_scan_complete(self, findings_count: int, engine: str) -> AlertNotification | None:
        if not self._enabled("notify_security"):
            return None
        sev = "warning" if findings_count > 0 else "info"
        msg = (
            f"{engine} finished: {findings_count} item(s) require your review."
            if findings_count > 0
            else f"{engine} finished with no suspicious findings."
        )
        return self._emit("scan_complete", "Security Scan Complete", msg, sev)

    def notify_suspicious_detected(self, count: int) -> AlertNotification | None:
        if count <= 0 or not self._enabled("notify_security"):
            return None
        return self._emit(
            "suspicious_detected",
            "Suspicious Item Detected",
            f"{count} suspicious item(s) flagged. Inspect them in Smart Security Center.",
            "critical",
        )
