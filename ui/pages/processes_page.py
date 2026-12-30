"""Searchable, sortable Process Manager with safety classifications and protected-process blocking."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.platform_utils import format_bytes
from core.process_manager import ProcessEntry
from ui.context import AppContext
from ui.widgets.dialogs import ProcessConfirmDialog


class ProcessesPage(QWidget):
    """Live process table that clearly distinguishes essential, trusted, unknown, and PUA apps."""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._processes: list[ProcessEntry] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        top = QHBoxLayout()
        top.setSpacing(10)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Search process name, PID, or description...")
        self.search_edit.textChanged.connect(self._apply_filter)
        top.addWidget(self.search_edit, 2)

        self.sort_combo = QComboBox()
        self.sort_combo.addItems(["Sort: Memory", "Sort: CPU", "Sort: Name"])
        self.sort_combo.currentIndexChanged.connect(self.refresh)
        top.addWidget(self.sort_combo)

        self.hide_sys_cb = QCheckBox("Hide Essential OS Processes")
        self.hide_sys_cb.stateChanged.connect(self._apply_filter)
        top.addWidget(self.hide_sys_cb)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh)
        top.addWidget(refresh_btn)
        layout.addLayout(top)

        self.status_lbl = QLabel("Loaded 0 processes.")
        self.status_lbl.setObjectName("mutedText")
        layout.addWidget(self.status_lbl)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "Process Name", "PID", "CPU %", "RAM", "Safety Status", "Description", "User"
        ])
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table, 1)

        footer = QHBoxLayout()
        self.detail_btn = QPushButton("Inspect Selected")
        self.detail_btn.clicked.connect(self._inspect_selected)
        footer.addWidget(self.detail_btn)

        self.kill_btn = QPushButton("End Selected Task...")
        self.kill_btn.setObjectName("dangerBtn")
        self.kill_btn.clicked.connect(self._terminate_selected)
        footer.addWidget(self.kill_btn)

        note = QLabel("Essential Windows processes and security engines are strictly locked against termination.")
        note.setObjectName("mutedText")
        footer.addStretch()
        footer.addWidget(note)
        layout.addLayout(footer)

    def refresh(self) -> None:
        sort_map = {0: "memory", 1: "cpu", 2: "name"}
        sort_key = sort_map.get(self.sort_combo.currentIndex(), "memory")
        self._processes = self.ctx.process_mgr.list_processes(limit=300, sort_by=sort_key)
        self._apply_filter()

    def _apply_filter(self) -> None:
        query = self.search_edit.text().strip().lower()
        hide_sys = self.hide_sys_cb.isChecked()
        filtered = []
        for p in self._processes:
            if hide_sys and p.classification == "essential":
                continue
            if query and query not in p.name.lower() and query not in str(p.pid) and query not in p.description.lower():
                continue
            filtered.append(p)

        self._filtered = filtered
        self.table.setRowCount(len(filtered))
        color_map = {
            "essential": QColor("#38BDF8"),
            "trusted": QColor("#10B981"),
            "unknown": QColor("#F59E0B"),
            "pua": QColor("#EF4444"),
        }
        for r, p in enumerate(filtered):
            self.table.setItem(r, 0, QTableWidgetItem(p.name))
            self.table.setItem(r, 1, QTableWidgetItem(str(p.pid)))
            self.table.setItem(r, 2, QTableWidgetItem(f"{p.cpu_percent:.1f}%"))
            self.table.setItem(r, 3, QTableWidgetItem(format_bytes(p.memory_bytes)))
            cls_txt = f"{p.classification.upper()}" + (" (LOCKED)" if p.protected else "")
            cls_item = QTableWidgetItem(cls_txt)
            cls_item.setForeground(color_map.get(p.classification, QColor("#94A3B8")))
            self.table.setItem(r, 4, cls_item)
            self.table.setItem(r, 5, QTableWidgetItem(p.description))
            self.table.setItem(r, 6, QTableWidgetItem(p.username))

        self.status_lbl.setText(f"Showing {len(filtered)} of {len(self._processes)} running processes.")

    def _selected_proc(self) -> ProcessEntry | None:
        row = self.table.currentRow()
        if row < 0 or row >= len(getattr(self, "_filtered", [])):
            return None
        return self._filtered[row]

    def _inspect_selected(self) -> None:
        proc = self._selected_proc()
        if not proc:
            return
        d = self.ctx.process_mgr.describe_process_detail(proc.pid)
        QMessageBox.information(
            self,
            f"Process Details — {d.get('name')}",
            f"PID: {d.get('pid')}\n"
            f"Classification: {str(d.get('classification')).upper()}\n"
            f"Protected: {'Yes' if d.get('protected') else 'No'}\n"
            f"RAM: {format_bytes(float(d.get('memory_bytes', 0)))}\n\n"
            f"Purpose:\n{d.get('description')}\n\n"
            f"Path:\n{d.get('exe_path')}\n\n"
            f"Command:\n{d.get('cmdline')}",
        )

    def _terminate_selected(self) -> None:
        proc = self._selected_proc()
        if not proc:
            QMessageBox.information(self, "Select Process", "Select a process row first.")
            return
        detail = self.ctx.process_mgr.describe_process_detail(proc.pid)
        if detail.get("protected"):
            QMessageBox.warning(
                self,
                "Action Blocked for Safety",
                f"'{proc.name}' (PID {proc.pid}) is protected and cannot be terminated.\n\n{detail.get('description')}",
            )
            return
        dlg = ProcessConfirmDialog(detail, parent=self)
        if dlg.exec() == ProcessConfirmDialog.DialogCode.Accepted:
            ok, msg = self.ctx.process_mgr.terminate_process(proc.pid, expected_name=proc.name, force=dlg.force_checked)
            if ok:
                QMessageBox.information(self, "Process Closed", msg)
            else:
                QMessageBox.warning(self, "Could Not Close", msg)
            self.refresh()
