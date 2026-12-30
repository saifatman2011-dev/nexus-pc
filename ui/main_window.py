"""Main desktop window for NEXUS PC with sidebar navigation, tray integration, and live telemetry loop."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QSize, Qt, QTimer
from PySide6.QtGui import QAction, QCloseEvent
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from core.config import APP_NAME, APP_TAGLINE, APP_VERSION
from core.database import Database
from core.junk_cleaner import JunkCleaner
from core.notifications import NotificationManager
from core.performance_booster import PerformanceBooster
from core.platform_utils import is_admin
from core.process_manager import ProcessManager
from core.security_center import SecurityCenter
from core.startup_manager import StartupManager
from core.system_monitor import SystemMonitor
from core.vpn_manager import VpnManager
from ui.context import AppContext
from ui.icons import get_icon, render_svg_pixmap
from ui.pages.booster_page import BoosterPage
from ui.pages.cleaner_page import CleanerPage
from ui.pages.dashboard_page import DashboardPage
from ui.pages.monitor_page import MonitorPage
from ui.pages.processes_page import ProcessesPage
from ui.pages.security_page import SecurityPage
from ui.pages.settings_page import SettingsPage
from ui.pages.startup_page import StartupPage
from ui.pages.vpn_page import VpnPage
from ui.widgets.cards import StatusPill
from ui.widgets.toast import ToastBanner

_NAV_ITEMS = [
    ("dashboard", "Dashboard", "Overview, health score, and Quick Boost"),
    ("booster", "Performance Booster", "Safe optimization opportunities and audit log"),
    ("processes", "Process Manager", "Running applications and safety classifications"),
    ("startup", "Startup Manager", "Control sign-in apps with backup and restore"),
    ("security", "Security Center", "Microsoft Defender integration, triage, and Quarantine"),
    ("monitor", "System Monitor", "Real-time CPU, GPU, RAM, storage, battery, and network"),
    ("cleaner", "Junk Cleaner", "Safe temporary file preview and cleanup"),
    ("vpn", "VPN", "WireGuard and OpenVPN encrypted tunnel management"),
    ("settings", "Settings", "Thresholds, notifications, integrations, and logs"),
]


class MainWindow(QMainWindow):
    """Primary window assembling all 9 NEXUS PC modules."""

    def __init__(self, db: Database | None = None, enable_timer: bool = True) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} — {APP_TAGLINE}")
        self.setMinimumSize(1120, 720)
        self.resize(1320, 820)
        self.setWindowIcon(get_icon("logo", "#38BDF8", 32))

        self.db = db or Database()
        self.monitor = SystemMonitor()
        self.process_mgr = ProcessManager(db=self.db)
        self.startup_mgr = StartupManager(db=self.db)
        self.junk_cleaner = JunkCleaner(db=self.db)
        self.security = SecurityCenter(db=self.db)
        self.vpn = VpnManager(db=self.db)
        self.booster = PerformanceBooster(
            db=self.db,
            monitor=self.monitor,
            process_mgr=self.process_mgr,
            startup_mgr=self.startup_mgr,
            junk_cleaner=self.junk_cleaner,
        )
        self.notifier = NotificationManager(db=self.db)

        self.ctx = AppContext(
            db=self.db,
            monitor=self.monitor,
            process_mgr=self.process_mgr,
            startup_mgr=self.startup_mgr,
            junk_cleaner=self.junk_cleaner,
            security=self.security,
            vpn=self.vpn,
            booster=self.booster,
            notifier=self.notifier,
            notify_ui=self.show_notification,
            navigate=self.navigate_to,
        )

        self._suspicious_count = 0
        self._startup_count = 0
        self._security_label = "Checking..."
        self._security_tone = "info"
        self._security_healthy: bool | None = None
        self._force_quit = False

        self._build_ui()
        self._setup_tray()

        # Populate initial state
        self._refresh_security_summary()
        self._check_startup_baseline()
        self.tick_telemetry()

        # Live monitoring timer
        self._timer = QTimer(self)
        self._timer.timeout.connect(self.tick_telemetry)
        if enable_timer:
            self._timer.start(self.db.get_int("monitor_interval_ms", 1500))

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("centralRoot")
        self.setCentralWidget(root)

        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(240)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(14, 18, 14, 16)
        sb.setSpacing(6)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(render_svg_pixmap("logo", "#38BDF8", 30))
        brand_row.addWidget(logo)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        bt = QLabel(APP_NAME)
        bt.setObjectName("brandTitle")
        bs = QLabel(f"OPTIMIZER & SECURITY v{APP_VERSION}")
        bs.setObjectName("brandSubtitle")
        brand_text.addWidget(bt)
        brand_text.addWidget(bs)
        brand_row.addLayout(brand_text)
        brand_row.addStretch()
        sb.addLayout(brand_row)
        sb.addSpacing(14)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        self._nav_buttons: dict[str, QPushButton] = {}
        self._page_meta: dict[str, tuple[str, str]] = {}

        for key, label, desc in _NAV_ITEMS:
            btn = QPushButton(f"  {label}")
            btn.setObjectName("navButton")
            btn.setCheckable(True)
            btn.setIcon(get_icon(key, "#94A3B8", 18))
            btn.setIconSize(QSize(18, 18))
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _chk=False, k=key: self.navigate_to(k))
            self._nav_group.addButton(btn)
            self._nav_buttons[key] = btn
            self._page_meta[key] = (label, desc)
            sb.addWidget(btn)

        sb.addStretch()

        priv_txt = "Administrator" if is_admin() else "Standard User"
        priv_tone = "ok" if is_admin() else "muted"
        sb.addWidget(StatusPill(priv_txt, priv_tone))
        outer.addWidget(sidebar)

        # Right area: top bar + stacked pages
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)

        topbar = QFrame()
        topbar.setObjectName("topBar")
        topbar.setFixedHeight(64)
        tb = QHBoxLayout(topbar)
        tb.setContentsMargins(24, 0, 24, 0)
        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        self.page_title = QLabel("Dashboard")
        self.page_title.setObjectName("pageTitle")
        self.page_subtitle = QLabel("Overview, health score, and Quick Boost")
        self.page_subtitle.setObjectName("pageSubtitle")
        title_col.addWidget(self.page_title)
        title_col.addWidget(self.page_subtitle)
        tb.addLayout(title_col)
        tb.addStretch()

        self.notif_btn = QPushButton("  Alerts (0)")
        self.notif_btn.setIcon(get_icon("bell", "#94A3B8", 16))
        self.notif_btn.clicked.connect(self._show_alert_history)
        tb.addWidget(self.notif_btn)
        right.addWidget(topbar)

        self.stack = QStackedWidget()
        self.dashboard_page = DashboardPage(self.ctx)
        self.booster_page = BoosterPage(self.ctx)
        self.processes_page = ProcessesPage(self.ctx)
        self.startup_page = StartupPage(self.ctx)
        self.security_page = SecurityPage(self.ctx)
        self.monitor_page = MonitorPage(self.ctx)
        self.cleaner_page = CleanerPage(self.ctx)
        self.vpn_page = VpnPage(self.ctx)
        self.settings_page = SettingsPage(self.ctx)

        self.security_page.findings_updated.connect(self._on_findings_updated)
        self.settings_page.settings_saved.connect(self._on_settings_saved)

        self._pages: dict[str, QWidget] = {
            "dashboard": self.dashboard_page,
            "booster": self.booster_page,
            "processes": self.processes_page,
            "startup": self.startup_page,
            "security": self.security_page,
            "monitor": self.monitor_page,
            "cleaner": self.cleaner_page,
            "vpn": self.vpn_page,
            "settings": self.settings_page,
        }
        for page in self._pages.values():
            self.stack.addWidget(page)

        right.addWidget(self.stack, 1)
        outer.addLayout(right, 1)

        # Fade effect for smooth page transitions
        self._fade_effect = QGraphicsOpacityEffect(self.stack)
        self._fade_effect.setOpacity(1.0)
        self.stack.setGraphicsEffect(self._fade_effect)
        self._fade_anim = QPropertyAnimation(self._fade_effect, b"opacity", self)
        self._fade_anim.setDuration(180)
        self._fade_anim.setStartValue(0.65)
        self._fade_anim.setEndValue(1.0)
        self._fade_anim.setEasingCurve(QEasingCurve.Type.OutCubic)

        self.toast = ToastBanner(self)
        self._nav_buttons["dashboard"].setChecked(True)

    def _setup_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = None
            return
        self.tray = QSystemTrayIcon(get_icon("logo", "#38BDF8", 24), self)
        self.tray.setToolTip(f"{APP_NAME} — {APP_TAGLINE}")
        menu = QMenu(self)
        show_act = QAction("Open NEXUS PC", self)
        show_act.triggered.connect(self.showNormal)
        quit_act = QAction("Quit", self)
        quit_act.triggered.connect(self._quit_app)
        menu.addAction(show_act)
        menu.addSeparator()
        menu.addAction(quit_act)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda reason: self.showNormal() if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None
        )
        self.tray.show()

    def navigate_to(self, key: str) -> None:
        if key not in self._pages:
            return
        title, desc = self._page_meta[key]
        self.page_title.setText(title)
        self.page_subtitle.setText(desc)
        btn = self._nav_buttons[key]
        btn.setChecked(True)
        for k, b in self._nav_buttons.items():
            b.setIcon(get_icon(k, "#38BDF8" if k == key else "#94A3B8", 18))

        self.stack.setCurrentWidget(self._pages[key])
        self._fade_anim.stop()
        self._fade_anim.start()

        # Lazy refresh on page entry
        if key == "booster":
            self.booster_page.refresh()
        elif key == "processes":
            self.processes_page.refresh()
        elif key == "startup":
            self.startup_page.refresh()
            self._startup_count = len([e for e in self.startup_mgr.list_entries() if e.enabled])
        elif key == "security":
            self._refresh_security_summary()
        elif key == "vpn":
            self.vpn_page.update_status()
        elif key == "settings":
            self.settings_page.refresh_logs()

    def _refresh_security_summary(self) -> None:
        label, tone, healthy = self.security_page.refresh_status()
        self._security_label = label
        self._security_tone = tone
        self._security_healthy = healthy

    def _check_startup_baseline(self) -> None:
        entries = self.startup_mgr.list_entries()
        self._startup_count = len([e for e in entries if e.enabled])
        new_items = self.startup_mgr.detect_new_entries()
        if new_items:
            note = self.notifier.notify_new_startup([e.name for e in new_items])
            if note:
                self.show_notification(note.title, note.message, note.severity)

    def _on_findings_updated(self, count: int) -> None:
        self._suspicious_count = count
        if count > 0:
            note = self.notifier.notify_suspicious_detected(count)
            if note:
                self.show_notification(note.title, note.message, note.severity)

    def _on_settings_saved(self) -> None:
        self._timer.setInterval(self.db.get_int("monitor_interval_ms", 1500))
        self.show_notification("Settings Saved", "Monitoring interval and alert thresholds updated.", "success")

    def tick_telemetry(self) -> None:
        vpn_connected, vpn_label = self.vpn_page.update_status()
        snap = self.monitor.sample(
            startup_count=self._startup_count,
            suspicious_count=self._suspicious_count,
            security_healthy=self._security_healthy,
        )
        self.dashboard_page.update_snapshot(
            snap,
            startup_count=self._startup_count,
            suspicious_count=self._suspicious_count,
            security_label=self._security_label,
            security_tone=self._security_tone,
            vpn_connected=vpn_connected,
            vpn_label=vpn_label,
        )
        self.monitor_page.update_snapshot(snap)

        alerts = self.notifier.evaluate_snapshot(snap)
        vpn_note = self.notifier.notify_vpn_state(vpn_connected)
        if vpn_note:
            alerts.append(vpn_note)
        for alert in alerts:
            self.show_notification(alert.title, alert.message, alert.severity)
        self.notif_btn.setText(f"  Alerts ({len(self.notifier.history)})")

    def show_notification(self, title: str, message: str, severity: str = "info") -> None:
        self.toast.show_message(title, message, severity=severity)
        if self.tray and self.db.get_bool("notifications_enabled", True):
            icon_map = {
                "critical": QSystemTrayIcon.MessageIcon.Critical,
                "warning": QSystemTrayIcon.MessageIcon.Warning,
            }
            self.tray.showMessage(title, message, icon_map.get(severity, QSystemTrayIcon.MessageIcon.Information), 4000)

    def _show_alert_history(self) -> None:
        if not self.notifier.history:
            QMessageBox.information(self, "Alerts", "No alerts triggered in this session.")
            return
        lines = [f"[{n.severity.upper()}] {n.title}: {n.message}" for n in self.notifier.history[:15]]
        QMessageBox.information(self, "Recent Alerts", "\n\n".join(lines))

    def _quit_app(self) -> None:
        self._force_quit = True
        self._timer.stop()
        self.close()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        if self.tray and not self._force_quit and self.db.get_bool("minimize_to_tray", True):
            self.hide()
            self.tray.showMessage(APP_NAME, "NEXUS PC is still monitoring in the system tray.", QSystemTrayIcon.MessageIcon.Information, 2500)
            event.ignore()
            return
        self._timer.stop()
        self.db.close()
        event.accept()
