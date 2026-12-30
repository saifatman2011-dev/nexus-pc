"""Startup Manager page with enable/disable controls, risk flags, and one-click undo restore."""

from __future__ import annotations

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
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

from core.startup_manager import StartupEntry
from ui.context import AppContext


class StartupPage(QWidget):
    """Manage Windows Registry/Startup folder items (or XDG autostart on Linux) safely."""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._entries: list[StartupEntry] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        header = QLabel("Manage applications that launch automatically at sign-in. Every change is backed up in SQLite so you can undo it.")
        header.setObjectName("mutedText")
        header.setWordWrap(True)
        layout.addWidget(header)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Application", "Status", "Risk", "Source", "Publisher Hint", "Command / Path"])
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table, 1)

        btns = QHBoxLayout()
        self.toggle_btn = QPushButton("Enable / Disable Selected")
        self.toggle_btn.setObjectName("primaryBtn")
        self.toggle_btn.clicked.connect(self._toggle_selected)
        btns.addWidget(self.toggle_btn)

        undo_btn = QPushButton("Restore Last Backup")
        undo_btn.clicked.connect(self._restore_last)
        btns.addWidget(undo_btn)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh)
        btns.addWidget(refresh_btn)

        self.count_lbl = QLabel("")
        self.count_lbl.setObjectName("mutedText")
        btns.addStretch()
        btns.addWidget(self.count_lbl)
        layout.addLayout(btns)

    def refresh(self) -> None:
        self._entries = self.ctx.startup_mgr.list_entries()
        self.table.setRowCount(len(self._entries))
        risk_colors = {"high": QColor("#EF4444"), "medium": QColor("#F59E0B"), "low": QColor("#10B981")}
        for r, e in enumerate(self._entries):
            self.table.setItem(r, 0, QTableWidgetItem(e.name))
            st_item = QTableWidgetItem("ENABLED" if e.enabled else "DISABLED")
            st_item.setForeground(QColor("#10B981") if e.enabled else QColor("#94A3B8"))
            self.table.setItem(r, 1, st_item)
            rk_item = QTableWidgetItem(e.risk_level.upper())
            rk_item.setForeground(risk_colors.get(e.risk_level, QColor("#94A3B8")))
            rk_item.setToolTip(e.risk_reason)
            self.table.setItem(r, 2, rk_item)
            self.table.setItem(r, 3, QTableWidgetItem(e.source))
            self.table.setItem(r, 4, QTableWidgetItem(e.publisher_hint))
            self.table.setItem(r, 5, QTableWidgetItem(e.command))

        enabled_cnt = sum(1 for e in self._entries if e.enabled)
        self.count_lbl.setText(f"{len(self._entries)} total  ·  {enabled_cnt} enabled")

    def _toggle_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._entries):
            QMessageBox.information(self, "Select Entry", "Select a startup entry first.")
            return
        entry = self._entries[row]
        action_word = "Disable" if entry.enabled else "Enable"
        reply = QMessageBox.question(
            self,
            f"{action_word} Startup Item",
            f"{action_word} '{entry.name}'?\n\nSource: {entry.source}\nCommand: {entry.command}\n\n"
            "A backup is saved automatically so you can restore it anytime.",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = self.ctx.startup_mgr.set_enabled(entry, not entry.enabled)
        if ok:
            QMessageBox.information(self, "Startup Updated", msg)
        else:
            QMessageBox.warning(self, "Update Failed", msg)
        self.refresh()

    def _restore_last(self) -> None:
        ok, msg = self.ctx.startup_mgr.restore_latest_backup()
        if ok:
            QMessageBox.information(self, "Restored", msg)
        else:
            QMessageBox.warning(self, "Restore Failed", msg)
        self.refresh()
