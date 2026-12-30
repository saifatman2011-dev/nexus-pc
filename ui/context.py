"""Shared application services context injected into all UI pages."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from core.database import Database
from core.junk_cleaner import JunkCleaner
from core.notifications import NotificationManager
from core.performance_booster import PerformanceBooster
from core.process_manager import ProcessManager
from core.security_center import SecurityCenter
from core.startup_manager import StartupManager
from core.system_monitor import SystemMonitor
from core.vpn_manager import VpnManager


@dataclass
class AppContext:
    db: Database
    monitor: SystemMonitor
    process_mgr: ProcessManager
    startup_mgr: StartupManager
    junk_cleaner: JunkCleaner
    security: SecurityCenter
    vpn: VpnManager
    booster: PerformanceBooster
    notifier: NotificationManager
    notify_ui: Callable[[str, str, str], None] | None = None
    navigate: Callable[[str], None] | None = None
