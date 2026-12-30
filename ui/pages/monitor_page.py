"""Deep Smart System Analysis page with hardware telemetry, per-core bars, disks, and health breakdown."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.platform_utils import format_bytes, format_duration, format_speed_bps
from core.system_monitor import SystemSnapshot
from ui.context import AppContext
from ui.widgets.cards import MetricCard
from ui.widgets.charts import CoreBarChart, LiveLineChart


class MonitorPage(QScrollArea):
    """Comprehensive live hardware & OS telemetry analysis dashboard."""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.setWidgetResizable(True)

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(24, 20, 24, 24)
        layout.setSpacing(14)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.cpu_card = MetricCard("CPU Utilization", "cpu", "#38BDF8")
        self.temp_card = MetricCard("CPU Temperature", "monitor", "#F59E0B", show_progress=False)
        self.ram_card = MetricCard("RAM Consumption", "memory", "#818CF8")
        self.gpu_card = MetricCard("GPU Utilization", "booster", "#A855F7")
        self.batt_card = MetricCard("Battery & Health", "startup", "#10B981")
        self.net_card = MetricCard("Network Speed", "globe", "#22D3EE", show_progress=False)
        grid.addWidget(self.cpu_card, 0, 0)
        grid.addWidget(self.temp_card, 0, 1)
        grid.addWidget(self.ram_card, 0, 2)
        grid.addWidget(self.gpu_card, 1, 0)
        grid.addWidget(self.batt_card, 1, 1)
        grid.addWidget(self.net_card, 1, 2)
        layout.addLayout(grid)

        self.cpu_chart = LiveLineChart("CPU & RAM History", y_max=100.0, unit="%")
        self.cpu_chart.add_series("CPU", "#38BDF8")
        self.cpu_chart.add_series("RAM", "#818CF8")
        layout.addWidget(self.cpu_chart)

        self.core_chart = CoreBarChart()
        layout.addWidget(self.core_chart)

        bottom = QHBoxLayout()
        bottom.setSpacing(14)

        # Disks table
        disk_card = QFrame()
        disk_card.setObjectName("card")
        dl = QVBoxLayout(disk_card)
        dl.setContentsMargins(16, 14, 16, 14)
        dt = QLabel("Storage Volumes")
        dt.setObjectName("sectionTitle")
        dl.addWidget(dt)
        self.disk_table = QTableWidget(0, 5)
        self.disk_table.setHorizontalHeaderLabels(["Mount", "FS", "Used", "Free", "Total"])
        self.disk_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.disk_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.disk_table.setMinimumHeight(140)
        dl.addWidget(self.disk_table)
        bottom.addWidget(disk_card, 3)

        # Health score breakdown
        hb_card = QFrame()
        hb_card.setObjectName("card")
        hbl = QVBoxLayout(hb_card)
        hbl.setContentsMargins(16, 14, 16, 14)
        ht = QLabel("PC Health Score Breakdown")
        ht.setObjectName("sectionTitle")
        hbl.addWidget(ht)
        self.hb_table = QTableWidget(0, 3)
        self.hb_table.setHorizontalHeaderLabels(["Factor", "Reading", "Penalty"])
        self.hb_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.hb_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.hb_table.setMinimumHeight(140)
        hbl.addWidget(self.hb_table)
        bottom.addWidget(hb_card, 2)

        layout.addLayout(bottom)
        layout.addStretch()
        self.setWidget(body)

    def update_snapshot(self, snap: SystemSnapshot) -> None:
        freq = f"{snap.cpu_freq_mhz:.0f} MHz" if snap.cpu_freq_mhz else "—"
        self.cpu_card.set_data(f"{snap.cpu_percent:.1f}%", f"{snap.cpu_count_physical} cores · {freq} · Up {format_duration(snap.uptime_seconds)}", snap.cpu_percent)
        if snap.cpu_temp_c is not None:
            self.temp_card.set_data(f"{snap.cpu_temp_c:.1f} °C", snap.cpu_temp_source)
        else:
            self.temp_card.set_data("N/A", snap.cpu_temp_source)

        self.ram_card.set_data(
            f"{snap.ram_percent:.1f}%",
            f"Avail: {format_bytes(snap.ram_available_bytes)} · Swap: {snap.swap_percent:.0f}%",
            snap.ram_percent,
        )
        if snap.gpu_percent is not None:
            sub = f"{snap.gpu_name}" + (f" · {snap.gpu_temp_c:.0f}°C" if snap.gpu_temp_c is not None else "")
            self.gpu_card.set_data(f"{snap.gpu_percent:.0f}%", sub, snap.gpu_percent)
        else:
            self.gpu_card.set_data("N/A", "No supported GPU telemetry detected (NVIDIA nvidia-smi)", 0.0)

        if snap.battery_percent is not None:
            hp = f"Health: {snap.battery_health_percent:.0f}%" if snap.battery_health_percent is not None else "Health: N/A"
            plug = "Charging/AC" if snap.battery_plugged else "Discharging"
            self.batt_card.set_data(f"{snap.battery_percent:.0f}%", f"{plug} · {hp}", snap.battery_percent)
        else:
            self.batt_card.set_data("AC Power", "No battery detected on this device", 100.0)

        self.net_card.set_data(
            f"↓ {format_speed_bps(snap.net_recv_bps)}",
            f"↑ {format_speed_bps(snap.net_sent_bps)} · Total {format_bytes(snap.net_total_recv)}",
        )

        self.cpu_chart.push_values(snap.cpu_percent, snap.ram_percent)
        self.core_chart.set_cores(snap.cpu_per_core)

        self.disk_table.setRowCount(len(snap.disks))
        for r, d in enumerate(snap.disks):
            self.disk_table.setItem(r, 0, QTableWidgetItem(d.mountpoint))
            self.disk_table.setItem(r, 1, QTableWidgetItem(d.fstype))
            self.disk_table.setItem(r, 2, QTableWidgetItem(f"{format_bytes(d.used_bytes)} ({d.percent:.0f}%)"))
            self.disk_table.setItem(r, 3, QTableWidgetItem(format_bytes(d.free_bytes)))
            self.disk_table.setItem(r, 4, QTableWidgetItem(format_bytes(d.total_bytes)))

        self.hb_table.setRowCount(len(snap.health_breakdown))
        for r, row in enumerate(snap.health_breakdown):
            self.hb_table.setItem(r, 0, QTableWidgetItem(str(row["factor"])))
            self.hb_table.setItem(r, 1, QTableWidgetItem(str(row["value"])))
            pen = int(row["penalty"])
            self.hb_table.setItem(r, 2, QTableWidgetItem(f"-{pen}" if pen else "0"))
