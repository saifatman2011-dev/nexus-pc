"""Real WireGuard & OpenVPN VPN page — zero simulated tunnels or fake protection badges."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.platform_utils import format_duration, format_speed_bps
from ui.context import AppContext
from ui.widgets.cards import MetricCard, StatusPill
from ui.widgets.dialogs import AddVpnProfileDialog


class VpnPage(QWidget):
    """Manages real WireGuard / OpenVPN configurations and verified encrypted tunnel status."""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._profiles: list[dict] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        # Status Hero
        hero = QFrame()
        hero.setObjectName("heroCard")
        hl = QHBoxLayout(hero)
        hl.setContentsMargins(24, 20, 24, 20)
        hl.setSpacing(18)

        col = QVBoxLayout()
        col.setSpacing(6)
        top_row = QHBoxLayout()
        title = QLabel("Encrypted VPN Tunnel")
        title.setStyleSheet("font-size: 19px; font-weight: 700; color: #F8FAFC;")
        top_row.addWidget(title)
        self.status_pill = StatusPill("DISCONNECTED", "muted")
        top_row.addWidget(self.status_pill)
        top_row.addStretch()
        col.addLayout(top_row)

        self.status_msg = QLabel("Checking installed VPN backends (WireGuard / OpenVPN)...")
        self.status_msg.setObjectName("mutedText")
        self.status_msg.setWordWrap(True)
        col.addWidget(self.status_msg)

        self.backend_lbl = QLabel("")
        self.backend_lbl.setStyleSheet("font-size: 11px; color: #64748B;")
        self.backend_lbl.setWordWrap(True)
        col.addWidget(self.backend_lbl)
        hl.addLayout(col, 1)

        self.connect_btn = QPushButton("Connect VPN")
        self.connect_btn.setObjectName("primaryBtn")
        self.connect_btn.setMinimumSize(150, 44)
        self.connect_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.connect_btn.clicked.connect(self._toggle_connection)
        hl.addWidget(self.connect_btn)
        layout.addWidget(hero)

        # Metrics row
        grid = QGridLayout()
        grid.setSpacing(12)
        self.ip_card = MetricCard("Public IP", "globe", "#38BDF8", show_progress=False)
        self.dur_card = MetricCard("Connection Duration", "monitor", "#818CF8", show_progress=False)
        self.rx_card = MetricCard("Tunnel Download", "disk", "#10B981", show_progress=False)
        self.tx_card = MetricCard("Tunnel Upload", "booster", "#F59E0B", show_progress=False)
        grid.addWidget(self.ip_card, 0, 0)
        grid.addWidget(self.dur_card, 0, 1)
        grid.addWidget(self.rx_card, 0, 2)
        grid.addWidget(self.tx_card, 0, 3)
        layout.addLayout(grid)

        # Profile selector & settings card
        cfg_card = QFrame()
        cfg_card.setObjectName("card")
        cl = QVBoxLayout(cfg_card)
        cl.setContentsMargins(20, 16, 20, 16)
        cl.setSpacing(12)

        ct = QLabel("Server Location & Tunnel Configuration")
        ct.setObjectName("sectionTitle")
        cl.addWidget(ct)

        row = QHBoxLayout()
        row.addWidget(QLabel("Active Profile:"))
        self.profile_combo = QComboBox()
        self.profile_combo.setMinimumWidth(260)
        row.addWidget(self.profile_combo, 1)

        add_btn = QPushButton("Import Profile (.conf / .ovpn)...")
        add_btn.setObjectName("primaryBtn")
        add_btn.clicked.connect(self._import_profile)
        row.addWidget(add_btn)

        ip_btn = QPushButton("Check Public IP")
        ip_btn.clicked.connect(self._check_ip)
        row.addWidget(ip_btn)
        cl.addLayout(row)

        opts = QHBoxLayout()
        self.auto_cb = QCheckBox("Auto-reconnect on drop")
        self.auto_cb.setChecked(self.ctx.db.get_bool("vpn_auto_reconnect", False))
        self.auto_cb.stateChanged.connect(lambda: self.ctx.db.set_setting("vpn_auto_reconnect", self.auto_cb.isChecked()))
        opts.addWidget(self.auto_cb)

        self.ks_cb = QCheckBox("Kill switch preference (requires WireGuard/provider firewall rules)")
        self.ks_cb.setChecked(self.ctx.db.get_bool("vpn_kill_switch", False))
        self.ks_cb.stateChanged.connect(lambda: self.ctx.db.set_setting("vpn_kill_switch", self.ks_cb.isChecked()))
        opts.addWidget(self.ks_cb)
        opts.addStretch()

        clear_btn = QPushButton("Clear VPN Settings")
        clear_btn.setObjectName("dangerBtn")
        clear_btn.clicked.connect(self._clear_settings)
        opts.addWidget(clear_btn)
        cl.addLayout(opts)

        hint = QLabel(
            "Security Notice: NEXUS PC never simulates VPN encryption. Import a real WireGuard or OpenVPN "
            "configuration from a legitimate provider. Kill switch enforcement depends on your provider or Windows Firewall."
        )
        hint.setObjectName("mutedText")
        hint.setWordWrap(True)
        cl.addWidget(hint)
        layout.addWidget(cfg_card)
        layout.addStretch()

        self.refresh_profiles()
        self.update_status()

    def refresh_profiles(self) -> None:
        self._profiles = self.ctx.vpn.list_profiles()
        self.profile_combo.clear()
        if not self._profiles:
            self.profile_combo.addItem("No profiles imported yet")
            self.profile_combo.setEnabled(False)
        else:
            self.profile_combo.setEnabled(True)
            for p in self._profiles:
                self.profile_combo.addItem(f"{p['name']} — {p['location']} ({p['protocol'].upper()})")

    def update_status(self) -> tuple[bool, str]:
        backends = self.ctx.vpn.detect_backends()
        st = self.ctx.vpn.get_status()
        self.backend_lbl.setText(
            f"Backends detected — WireGuard: {backends.wireguard_exe or backends.wg_quick_exe or 'Not installed'}  |  "
            f"OpenVPN: {backends.openvpn_exe or 'Not installed'}"
        )
        if st.connected:
            self.status_pill.set_tone("ok", "CONNECTED")
            self.connect_btn.setText("Disconnect")
            self.connect_btn.setObjectName("dangerBtn")
            self.connect_btn.style().unpolish(self.connect_btn)
            self.connect_btn.style().polish(self.connect_btn)
            label = f"{st.active_profile}"
        else:
            self.status_pill.set_tone("muted", "DISCONNECTED")
            self.connect_btn.setText("Connect VPN")
            self.connect_btn.setObjectName("primaryBtn")
            self.connect_btn.style().unpolish(self.connect_btn)
            self.connect_btn.style().polish(self.connect_btn)
            label = "Disconnected"

        self.status_msg.setText(st.message)
        self.ip_card.set_data(st.public_ip or "Click Check IP", "Verified via ipify.org when requested")
        self.dur_card.set_data(format_duration(st.connected_seconds), st.interface_name or "No active tunnel")
        self.rx_card.set_data(format_speed_bps(st.rx_bps), "Interface RX")
        self.tx_card.set_data(format_speed_bps(st.tx_bps), "Interface TX")
        return st.connected, label

    def _toggle_connection(self) -> None:
        st = self.ctx.vpn.get_status()
        if st.connected:
            ok, msg = self.ctx.vpn.disconnect()
            QMessageBox.information(self, "VPN Disconnected", msg) if ok else QMessageBox.warning(self, "Disconnect Error", msg)
            self.update_status()
            return

        if not self._profiles:
            QMessageBox.information(
                self,
                "Import VPN Profile First",
                "Import a legitimate WireGuard (.conf) or OpenVPN (.ovpn) configuration file before connecting.",
            )
            return
        idx = self.profile_combo.currentIndex()
        profile = self._profiles[max(0, min(idx, len(self._profiles) - 1))]
        ok, msg = self.ctx.vpn.connect(profile)
        if ok:
            QMessageBox.information(self, "VPN Connection", msg)
        else:
            QMessageBox.warning(self, "Could Not Connect VPN", msg)
        self.update_status()

    def _import_profile(self) -> None:
        dlg = AddVpnProfileDialog(parent=self)
        if dlg.exec() == AddVpnProfileDialog.DialogCode.Accepted and dlg.result_data:
            d = dlg.result_data
            ok, msg = self.ctx.vpn.import_profile(
                name=d["name"],
                protocol=d["protocol"],
                location=d["location"],
                source_config_path=d["path"],
                auto_reconnect=d["auto_reconnect"],
                kill_switch=d["kill_switch"],
            )
            QMessageBox.information(self, "Profile Imported", msg) if ok else QMessageBox.warning(self, "Import Failed", msg)
            self.refresh_profiles()

    def _check_ip(self) -> None:
        ip = self.ctx.vpn.fetch_public_ip()
        self.ip_card.set_data(ip, "Latest external IP lookup")

    def _clear_settings(self) -> None:
        reply = QMessageBox.question(
            self,
            "Clear VPN Settings",
            "Disconnect any active tunnel and remove all imported VPN profiles from NEXUS PC?",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = self.ctx.vpn.clear_all_settings()
        self.auto_cb.setChecked(False)
        self.ks_cb.setChecked(False)
        self.refresh_profiles()
        self.update_status()
        QMessageBox.information(self, "Cleared", msg)
