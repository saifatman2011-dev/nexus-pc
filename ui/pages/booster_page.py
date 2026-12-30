"""Performance Booster page showing heavy apps, optimization suggestions, and operation history."""

from __future__ import annotations

import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.platform_utils import format_bytes
from ui.context import AppContext
from ui.widgets.dialogs import ProcessConfirmDialog, QuickBoostDialog


class BoosterPage(QWidget):
    """Dedicated performance optimization hub with resource hogs, safe closing, and audit log."""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._heavy_rows: list = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        # Action banner
        banner = QFrame()
        banner.setObjectName("heroCard")
        bl = QHBoxLayout(banner)
        bl.setContentsMargins(20, 16, 20, 16)
        text_col = QVBoxLayout()
        t = QLabel("Intelligent Performance Booster")
        t.setStyleSheet("font-size: 17px; font-weight: 700; color: #F8FAFC;")
        sub = QLabel(
            "Identifies resource-heavy non-essential apps, startup clutter, and safe temp files. "
            "Nothing is closed or removed without your explicit confirmation."
        )
        sub.setObjectName("mutedText")
        sub.setWordWrap(True)
        text_col.addWidget(t)
        text_col.addWidget(sub)
        bl.addLayout(text_col, 1)

        self.boost_btn = QPushButton("⚡  Run Quick Boost")
        self.boost_btn.setObjectName("boostBtn")
        self.boost_btn.clicked.connect(self._run_quick_boost)
        bl.addWidget(self.boost_btn)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh)
        bl.addWidget(refresh_btn)
        layout.addWidget(banner)

        # Heavy apps table
        heavy_title = QLabel("Resource-Heavy Background Applications (Safe to Inspect)")
        heavy_title.setObjectName("sectionTitle")
        layout.addWidget(heavy_title)

        self.heavy_table = QTableWidget(0, 6)
        self.heavy_table.setHorizontalHeaderLabels(["Application", "PID", "CPU %", "RAM", "Classification", "Purpose / Description"])
        self.heavy_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.heavy_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.heavy_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.heavy_table.setAlternatingRowColors(True)
        layout.addWidget(self.heavy_table, 2)

        action_row = QHBoxLayout()
        self.close_btn = QPushButton("Close Selected Application...")
        self.close_btn.setObjectName("dangerBtn")
        self.close_btn.clicked.connect(self._close_selected)
        action_row.addWidget(self.close_btn)

        undo_startup = QPushButton("Undo Last Startup Change")
        undo_startup.clicked.connect(self._undo_startup)
        action_row.addWidget(undo_startup)
        action_row.addStretch()
        layout.addLayout(action_row)

        # Recent optimization log
        log_title = QLabel("Optimization Audit Log")
        log_title.setObjectName("sectionTitle")
        layout.addWidget(log_title)

        self.log_table = QTableWidget(0, 5)
        self.log_table.setHorizontalHeaderLabels(["Time", "Module", "Action", "Status", "Details"])
        self.log_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.log_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.log_table.setAlternatingRowColors(True)
        layout.addWidget(self.log_table, 1)

    def refresh(self) -> None:
        self._heavy_rows = self.ctx.process_mgr.get_heavy_processes(min_cpu=8.0, min_ram_mb=120.0, include_protected=False)
        self.heavy_table.setRowCount(len(self._heavy_rows))
        for r, proc in enumerate(self._heavy_rows):
            self.heavy_table.setItem(r, 0, QTableWidgetItem(proc.name))
            self.heavy_table.setItem(r, 1, QTableWidgetItem(str(proc.pid)))
            self.heavy_table.setItem(r, 2, QTableWidgetItem(f"{proc.cpu_percent:.1f}%"))
            self.heavy_table.setItem(r, 3, QTableWidgetItem(format_bytes(proc.memory_bytes)))
            self.heavy_table.setItem(r, 4, QTableWidgetItem(proc.classification.upper()))
            self.heavy_table.setItem(r, 5, QTableWidgetItem(proc.description))

        logs = self.ctx.db.get_action_logs(limit=40)
        self.log_table.setRowCount(len(logs))
        for r, rec in enumerate(logs):
            ts = datetime.datetime.fromtimestamp(rec["timestamp"]).strftime("%H:%M:%S")
            self.log_table.setItem(r, 0, QTableWidgetItem(ts))
            self.log_table.setItem(r, 1, QTableWidgetItem(rec["module"]))
            self.log_table.setItem(r, 2, QTableWidgetItem(rec["action"]))
            self.log_table.setItem(r, 3, QTableWidgetItem(rec["status"]))
            self.log_table.setItem(r, 4, QTableWidgetItem(rec["details"]))

    def _run_quick_boost(self) -> None:
        dlg = QuickBoostDialog(self.ctx.booster, parent=self)
        dlg.exec()
        self.refresh()

    def _close_selected(self) -> None:
        row = self.heavy_table.currentRow()
        if row < 0 or row >= len(self._heavy_rows):
            QMessageBox.information(self, "Select Application", "Please select an application row first.")
            return
        proc = self._heavy_rows[row]
        detail = self.ctx.process_mgr.describe_process_detail(proc.pid)
        if detail.get("protected"):
            QMessageBox.warning(self, "Protected Process", f"'{proc.name}' is protected and cannot be closed.")
            return
        dlg = ProcessConfirmDialog(detail, parent=self)
        if dlg.exec() == ProcessConfirmDialog.DialogCode.Accepted:
            ok, msg = self.ctx.process_mgr.terminate_process(proc.pid, expected_name=proc.name, force=dlg.force_checked)
            if ok:
                QMessageBox.information(self, "Application Closed", msg)
            else:
                QMessageBox.warning(self, "Could Not Close", msg)
            self.refresh()

    def _undo_startup(self) -> None:
        ok, msg = self.ctx.startup_mgr.restore_latest_backup()
        if ok:
            QMessageBox.information(self, "Startup Restored", msg)
        else:
            QMessageBox.warning(self, "Restore Failed", msg)
        self.refresh()
