"""Main Dashboard page with PC health ring, live stats, charts, QUICK BOOST, and recommendations."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core.platform_utils import format_bytes, format_speed_bps
from core.system_monitor import SystemSnapshot
from ui.context import AppContext
from ui.widgets.cards import HealthRingWidget, MetricCard, StatusPill
from ui.widgets.charts import LiveLineChart
from ui.widgets.dialogs import QuickBoostDialog


class DashboardPage(QScrollArea):
    """Unified overview displaying health score, live metrics, security, VPN, and Quick Boost."""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.setWidgetResizable(True)

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(24, 20, 24, 24)
        layout.setSpacing(16)

        # Hero Card: Health Ring + Quick Boost + Status Pills
        hero = QFrame()
        hero.setObjectName("heroCard")
        hl = QHBoxLayout(hero)
        hl.setContentsMargins(24, 20, 24, 20)
        hl.setSpacing(24)

        self.health_ring = HealthRingWidget()
        hl.addWidget(self.health_ring)

        info_col = QVBoxLayout()
        info_col.setSpacing(8)
        hero_title = QLabel("System Health Overview")
        hero_title.setStyleSheet("font-size: 20px; font-weight: 700; color: #F8FAFC;")
        info_col.addWidget(hero_title)

        self.hero_sub = QLabel("Real-time telemetry active. Click Quick Boost to analyze safe optimization opportunities.")
        self.hero_sub.setObjectName("mutedText")
        self.hero_sub.setWordWrap(True)
        info_col.addWidget(self.hero_sub)

        pill_row = QHBoxLayout()
        pill_row.setSpacing(8)
        self.sec_pill = StatusPill("Security: Checking...", "info")
        self.vpn_pill = StatusPill("VPN: Disconnected", "muted")
        self.startup_pill = StatusPill("Startup: —", "info")
        self.susp_pill = StatusPill("Suspicious: 0", "ok")
        for p in (self.sec_pill, self.vpn_pill, self.startup_pill, self.susp_pill):
            pill_row.addWidget(p)
        pill_row.addStretch()
        info_col.addLayout(pill_row)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        self.boost_btn = QPushButton("⚡  QUICK BOOST")
        self.boost_btn.setObjectName("boostBtn")
        self.boost_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.boost_btn.clicked.connect(self._open_quick_boost)
        btn_row.addWidget(self.boost_btn)

        scan_btn = QPushButton("Open Security Center")
        scan_btn.clicked.connect(lambda: self.ctx.navigate and self.ctx.navigate("security"))
        btn_row.addWidget(scan_btn)

        vpn_btn = QPushButton("Manage VPN")
        vpn_btn.clicked.connect(lambda: self.ctx.navigate and self.ctx.navigate("vpn"))
        btn_row.addWidget(vpn_btn)
        btn_row.addStretch()
        info_col.addLayout(btn_row)

        hl.addLayout(info_col, 1)
        layout.addWidget(hero)

        # 4 Primary Metric Cards
        grid = QGridLayout()
        grid.setSpacing(14)
        self.cpu_card = MetricCard("CPU Usage", "cpu", "#38BDF8")
        self.ram_card = MetricCard("Memory (RAM)", "memory", "#818CF8")
        self.disk_card = MetricCard("Primary Storage", "disk", "#10B981")
        self.net_card = MetricCard("Network Speed", "globe", "#22D3EE", show_progress=False)
        grid.addWidget(self.cpu_card, 0, 0)
        grid.addWidget(self.ram_card, 0, 1)
        grid.addWidget(self.disk_card, 0, 2)
        grid.addWidget(self.net_card, 0, 3)
        layout.addLayout(grid)

        # Live Charts
        charts_row = QHBoxLayout()
        charts_row.setSpacing(14)
        self.perf_chart = LiveLineChart("Live CPU & Memory Utilization", y_max=100.0, unit="%")
        self.perf_chart.add_series("CPU", "#38BDF8")
        self.perf_chart.add_series("RAM", "#818CF8")
        charts_row.addWidget(self.perf_chart, 3)

        self.net_chart = LiveLineChart("Network Throughput (KB/s)", auto_scale=True, unit=" KB/s")
        self.net_chart.add_series("Down", "#10B981")
        self.net_chart.add_series("Up", "#F59E0B")
        charts_row.addWidget(self.net_chart, 2)
        layout.addLayout(charts_row)

        # Bottom row: Smart Recommendations + Quick Counters
        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(14)

        rec_card = QFrame()
        rec_card.setObjectName("card")
        rl = QVBoxLayout(rec_card)
        rl.setContentsMargins(16, 14, 16, 14)
        rec_title = QLabel("Smart Performance Recommendations")
        rec_title.setObjectName("sectionTitle")
        rl.addWidget(rec_title)
        self.rec_list = QListWidget()
        self.rec_list.setMinimumHeight(130)
        rl.addWidget(self.rec_list)
        bottom_row.addWidget(rec_card, 3)

        summary_card = QFrame()
        summary_card.setObjectName("card")
        sl = QVBoxLayout(summary_card)
        sl.setContentsMargins(16, 14, 16, 14)
        sl.setSpacing(8)
        st = QLabel("Live System Summary")
        st.setObjectName("sectionTitle")
        sl.addWidget(st)
        self.summary_labels: dict[str, QLabel] = {}
        for key, label in (
            ("procs", "Running Processes"),
            ("startup", "Startup Applications"),
            ("suspicious", "Suspicious Items"),
            ("temp", "CPU Temperature"),
            ("battery", "Battery Status"),
        ):
            row = QHBoxLayout()
            k_lbl = QLabel(label)
            k_lbl.setObjectName("mutedText")
            v_lbl = QLabel("—")
            v_lbl.setStyleSheet("font-weight: 600; color: #F1F5F9;")
            row.addWidget(k_lbl)
            row.addStretch()
            row.addWidget(v_lbl)
            sl.addLayout(row)
            self.summary_labels[key] = v_lbl
        sl.addStretch()
        bottom_row.addWidget(summary_card, 2)

        layout.addLayout(bottom_row)
        layout.addStretch()
        self.setWidget(body)

    def _open_quick_boost(self) -> None:
        dlg = QuickBoostDialog(self.ctx.booster, parent=self)
        dlg.exec()
        if self.ctx.notify_ui:
            self.ctx.notify_ui("Quick Boost", "Optimization workflow completed.", "info")

    def update_snapshot(
        self,
        snap: SystemSnapshot,
        startup_count: int,
        suspicious_count: int,
        security_label: str,
        security_tone: str,
        vpn_connected: bool,
        vpn_label: str,
    ) -> None:
        self.health_ring.set_health(snap.health_score, snap.health_label)
        freq_txt = f"{snap.cpu_freq_mhz:.0f} MHz" if snap.cpu_freq_mhz else f"{snap.cpu_count_logical} threads"
        self.cpu_card.set_data(f"{snap.cpu_percent:.1f}%", f"{snap.cpu_count_physical}C/{snap.cpu_count_logical}T · {freq_txt}", snap.cpu_percent)
        self.ram_card.set_data(
            f"{snap.ram_percent:.1f}%",
            f"{format_bytes(snap.ram_used_bytes)} / {format_bytes(snap.ram_total_bytes)} ({format_bytes(snap.ram_available_bytes)} free)",
            snap.ram_percent,
        )
        self.disk_card.set_data(
            f"{snap.primary_disk_percent:.1f}%",
            f"{format_bytes(snap.primary_disk_free_bytes)} free of {format_bytes(snap.primary_disk_total_bytes)}",
            snap.primary_disk_percent,
        )
        self.net_card.set_data(
            f"↓ {format_speed_bps(snap.net_recv_bps)}",
            f"↑ {format_speed_bps(snap.net_sent_bps)}",
        )

        self.perf_chart.push_values(snap.cpu_percent, snap.ram_percent)
        self.net_chart.push_values(snap.net_recv_bps / 1024.0, snap.net_sent_bps / 1024.0)

        self.sec_pill.set_tone(security_tone, f"Security: {security_label}")
        self.vpn_pill.set_tone("ok" if vpn_connected else "muted", f"VPN: {vpn_label}")
        self.startup_pill.set_tone("warn" if startup_count >= 12 else "info", f"Startup: {startup_count}")
        self.susp_pill.set_tone("danger" if suspicious_count > 0 else "ok", f"Suspicious: {suspicious_count}")

        self.summary_labels["procs"].setText(str(snap.running_processes))
        self.summary_labels["startup"].setText(str(startup_count))
        self.summary_labels["suspicious"].setText(str(suspicious_count))
        self.summary_labels["temp"].setText(f"{snap.cpu_temp_c:.1f} °C" if snap.cpu_temp_c is not None else "Unsupported")
        if snap.battery_percent is not None:
            plug = "Charging/AC" if snap.battery_plugged else "On Battery"
            self.summary_labels["battery"].setText(f"{snap.battery_percent:.0f}% ({plug})")
        else:
            self.summary_labels["battery"].setText("Desktop / No Battery")

        self.rec_list.clear()
        for rec in snap.recommendations:
            self.rec_list.addItem(f"•  {rec}")
