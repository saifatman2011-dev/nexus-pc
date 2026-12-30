"""Settings, thresholds, external tool paths, diagnostics, and log viewer page."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core.config import APP_NAME, APP_VERSION, IS_WINDOWS
from core.logger import read_recent_logs
from core.platform_utils import get_os_summary, is_admin, request_uac_elevation
from ui.context import AppContext


class SettingsPage(QScrollArea):
    """Application preferences, alert thresholds, integration paths, and diagnostics."""

    settings_saved = Signal()

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.setWidgetResizable(True)

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(24, 20, 24, 24)
        layout.setSpacing(14)

        # Monitoring & Thresholds
        mon_card = QFrame()
        mon_card.setObjectName("card")
        ml = QFormLayout(mon_card)
        ml.setContentsMargins(20, 16, 20, 16)
        ml.setSpacing(10)
        hdr = QLabel("Monitoring & Alert Thresholds")
        hdr.setObjectName("sectionTitle")
        ml.addRow(hdr)

        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(500, 10000)
        self.interval_spin.setSingleStep(250)
        self.interval_spin.setSuffix(" ms")
        ml.addRow("Refresh Interval:", self.interval_spin)

        self.cpu_spin = QSpinBox()
        self.cpu_spin.setRange(50, 99)
        self.cpu_spin.setSuffix(" %")
        ml.addRow("High CPU Alert Threshold:", self.cpu_spin)

        self.ram_spin = QSpinBox()
        self.ram_spin.setRange(50, 99)
        self.ram_spin.setSuffix(" %")
        ml.addRow("High RAM Alert Threshold:", self.ram_spin)

        self.disk_spin = QSpinBox()
        self.disk_spin.setRange(50, 99)
        self.disk_spin.setSuffix(" %")
        ml.addRow("Low Storage Alert Threshold:", self.disk_spin)
        layout.addWidget(mon_card)

        # Notifications
        notif_card = QFrame()
        notif_card.setObjectName("card")
        nl = QVBoxLayout(notif_card)
        nl.setContentsMargins(20, 16, 20, 16)
        nl.setSpacing(6)
        nh = QLabel("Notifications")
        nh.setObjectName("sectionTitle")
        nl.addWidget(nh)
        self.n_master = QCheckBox("Enable notifications")
        self.n_cpu = QCheckBox("High CPU usage alerts")
        self.n_ram = QCheckBox("High memory consumption alerts")
        self.n_disk = QCheckBox("Low storage space alerts")
        self.n_startup = QCheckBox("New startup application alerts")
        self.n_sec = QCheckBox("Security scan & suspicious item alerts")
        self.n_vpn = QCheckBox("VPN disconnection alerts")
        self.n_tray = QCheckBox("Minimize to system tray on close")
        for cb in (self.n_master, self.n_cpu, self.n_ram, self.n_disk, self.n_startup, self.n_sec, self.n_vpn, self.n_tray):
            nl.addWidget(cb)
        layout.addWidget(notif_card)

        # Integration Paths
        path_card = QFrame()
        path_card.setObjectName("card")
        pl = QFormLayout(path_card)
        pl.setContentsMargins(20, 16, 20, 16)
        pl.setSpacing(10)
        ph = QLabel("External Integration Paths (Optional Overrides)")
        ph.setObjectName("sectionTitle")
        pl.addRow(ph)

        self.def_edit = self._path_row(pl, "Microsoft Defender (MpCmdRun.exe):")
        self.wg_edit = self._path_row(pl, "WireGuard Binary:")
        self.ovpn_edit = self._path_row(pl, "OpenVPN Binary:")
        layout.addWidget(path_card)

        # Action Buttons
        btn_row = QHBoxLayout()
        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("primaryBtn")
        save_btn.clicked.connect(self._save)
        btn_row.addWidget(save_btn)

        reset_btn = QPushButton("Reset Defaults")
        reset_btn.clicked.connect(self._reset)
        btn_row.addWidget(reset_btn)

        if IS_WINDOWS and not is_admin():
            uac_btn = QPushButton("Relaunch as Administrator (UAC)")
            uac_btn.clicked.connect(self._elevate)
            btn_row.addWidget(uac_btn)

        btn_row.addStretch()
        layout.addLayout(btn_row)

        # System & Logs card
        diag_card = QFrame()
        diag_card.setObjectName("card")
        dl = QVBoxLayout(diag_card)
        dl.setContentsMargins(20, 16, 20, 16)
        dh = QLabel(f"System Info & Recent Logs — {APP_NAME} v{APP_VERSION}")
        dh.setObjectName("sectionTitle")
        dl.addWidget(dh)
        os_info = get_os_summary()
        info_lbl = QLabel(
            f"OS: {os_info['system']} {os_info['release']} ({os_info['machine']})  ·  "
            f"Python: {os_info['python']}  ·  Privileges: {os_info['privileges']}"
        )
        info_lbl.setObjectName("mutedText")
        dl.addWidget(info_lbl)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMinimumHeight(140)
        dl.addWidget(self.log_view)

        ref_log = QPushButton("Refresh Logs")
        ref_log.clicked.connect(self.refresh_logs)
        dl.addWidget(ref_log, 0)
        layout.addWidget(diag_card)

        layout.addStretch()
        self.setWidget(body)
        self.load_values()
        self.refresh_logs()

    def _path_row(self, form: QFormLayout, label: str) -> QLineEdit:
        row = QHBoxLayout()
        edit = QLineEdit()
        edit.setPlaceholderText("Auto-detect")
        btn = QPushButton("Browse...")
        btn.clicked.connect(lambda: self._browse_exe(edit))
        row.addWidget(edit, 1)
        row.addWidget(btn)
        form.addRow(label, row)
        return edit

    def _browse_exe(self, target: QLineEdit) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Executable")
        if path:
            target.setText(path)

    def load_values(self) -> None:
        db = self.ctx.db
        self.interval_spin.setValue(db.get_int("monitor_interval_ms", 1500))
        self.cpu_spin.setValue(db.get_int("cpu_alert_threshold", 90))
        self.ram_spin.setValue(db.get_int("ram_alert_threshold", 88))
        self.disk_spin.setValue(db.get_int("disk_alert_threshold", 90))
        self.n_master.setChecked(db.get_bool("notifications_enabled", True))
        self.n_cpu.setChecked(db.get_bool("notify_high_cpu", True))
        self.n_ram.setChecked(db.get_bool("notify_high_ram", True))
        self.n_disk.setChecked(db.get_bool("notify_low_disk", True))
        self.n_startup.setChecked(db.get_bool("notify_startup", True))
        self.n_sec.setChecked(db.get_bool("notify_security", True))
        self.n_vpn.setChecked(db.get_bool("notify_vpn", True))
        self.n_tray.setChecked(db.get_bool("minimize_to_tray", True))
        self.def_edit.setText(db.get_setting("defender_path"))
        self.wg_edit.setText(db.get_setting("wireguard_path"))
        self.ovpn_edit.setText(db.get_setting("openvpn_path"))

    def _save(self) -> None:
        db = self.ctx.db
        db.set_setting("monitor_interval_ms", self.interval_spin.value())
        db.set_setting("cpu_alert_threshold", self.cpu_spin.value())
        db.set_setting("ram_alert_threshold", self.ram_spin.value())
        db.set_setting("disk_alert_threshold", self.disk_spin.value())
        db.set_setting("notifications_enabled", self.n_master.isChecked())
        db.set_setting("notify_high_cpu", self.n_cpu.isChecked())
        db.set_setting("notify_high_ram", self.n_ram.isChecked())
        db.set_setting("notify_low_disk", self.n_disk.isChecked())
        db.set_setting("notify_startup", self.n_startup.isChecked())
        db.set_setting("notify_security", self.n_sec.isChecked())
        db.set_setting("notify_vpn", self.n_vpn.isChecked())
        db.set_setting("minimize_to_tray", self.n_tray.isChecked())
        db.set_setting("defender_path", self.def_edit.text().strip())
        db.set_setting("wireguard_path", self.wg_edit.text().strip())
        db.set_setting("openvpn_path", self.ovpn_edit.text().strip())
        db.log_action("settings", "save", "all", "success", "Updated application settings")
        self.settings_saved.emit()
        QMessageBox.information(self, "Settings Saved", "Your preferences have been applied and saved.")

    def _reset(self) -> None:
        reply = QMessageBox.question(self, "Reset Settings", "Reset all settings to defaults?")
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.ctx.db.reset_settings()
        self.load_values()
        self.settings_saved.emit()

    def _elevate(self) -> None:
        ok, msg = request_uac_elevation()
        if not ok:
            QMessageBox.warning(self, "Elevation Failed", msg)

    def refresh_logs(self) -> None:
        self.log_view.setPlainText(read_recent_logs(150))
