"""Junk & Temporary File Cleaner page with dry-run preview and safe selective deletion."""

from __future__ import annotations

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

from core.junk_cleaner import JunkItem
from core.platform_utils import format_bytes
from ui.context import AppContext


class CleanerPage(QWidget):
    """Scans safe temp/cache folders and removes only user-confirmed selections."""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._items: list[JunkItem] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        banner = QFrame()
        banner.setObjectName("heroCard")
        bl = QHBoxLayout(banner)
        bl.setContentsMargins(20, 16, 20, 16)
        col = QVBoxLayout()
        title = QLabel("Safe Junk & Temp Cleaner")
        title.setStyleSheet("font-size: 17px; font-weight: 700; color: #F8FAFC;")
        self.summary_lbl = QLabel("Click 'Scan for Junk Files' to preview reclaimable temporary files. System directories and browser passwords are never touched.")
        self.summary_lbl.setObjectName("mutedText")
        self.summary_lbl.setWordWrap(True)
        col.addWidget(title)
        col.addWidget(self.summary_lbl)
        bl.addLayout(col, 1)

        scan_btn = QPushButton("Scan for Junk Files")
        scan_btn.setObjectName("primaryBtn")
        scan_btn.clicked.connect(self.scan_now)
        bl.addWidget(scan_btn)

        self.clean_btn = QPushButton("Clean Selected")
        self.clean_btn.setObjectName("dangerBtn")
        self.clean_btn.setEnabled(False)
        self.clean_btn.clicked.connect(self._clean_selected)
        bl.addWidget(self.clean_btn)
        layout.addWidget(banner)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Select", "Category", "Size", "Age (days)", "File Path"])
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table, 1)

        footer = QHBoxLayout()
        sel_all = QPushButton("Select All")
        sel_all.clicked.connect(lambda: self._set_all_checks(True))
        sel_none = QPushButton("Select None")
        sel_none.clicked.connect(lambda: self._set_all_checks(False))
        footer.addWidget(sel_all)
        footer.addWidget(sel_none)
        footer.addStretch()
        self.cat_lbl = QLabel("")
        self.cat_lbl.setObjectName("mutedText")
        footer.addWidget(self.cat_lbl)
        layout.addLayout(footer)

    def scan_now(self) -> int:
        self._items = self.ctx.junk_cleaner.scan(max_files_per_category=300)
        total = sum(i.size_bytes for i in self._items)
        summary = self.ctx.junk_cleaner.summarize_by_category(self._items)
        self.summary_lbl.setText(
            f"Found {len(self._items)} safe temporary/cache file(s) totaling {format_bytes(total)} across {len(summary)} categories."
        )
        self.cat_lbl.setText("  ·  ".join(f"{k}: {format_bytes(v['bytes'])}" for k, v in summary.items())[:140])

        self.table.setRowCount(len(self._items))
        for r, item in enumerate(self._items):
            cb = QTableWidgetItem()
            cb.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            cb.setCheckState(Qt.CheckState.Checked)
            self.table.setItem(r, 0, cb)
            self.table.setItem(r, 1, QTableWidgetItem(item.category))
            self.table.setItem(r, 2, QTableWidgetItem(format_bytes(item.size_bytes)))
            self.table.setItem(r, 3, QTableWidgetItem(f"{item.modified_age_days:.1f}"))
            self.table.setItem(r, 4, QTableWidgetItem(item.path))

        self.clean_btn.setEnabled(bool(self._items))
        return total

    def _set_all_checks(self, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        for r in range(self.table.rowCount()):
            it = self.table.item(r, 0)
            if it:
                it.setCheckState(state)

    def _clean_selected(self) -> None:
        chosen: list[JunkItem] = []
        for r, item in enumerate(self._items):
            cell = self.table.item(r, 0)
            if cell and cell.checkState() == Qt.CheckState.Checked:
                chosen.append(item)
        if not chosen:
            QMessageBox.information(self, "Nothing Selected", "Select at least one file to clean.")
            return
        total = sum(i.size_bytes for i in chosen)
        reply = QMessageBox.question(
            self,
            "Confirm Cleanup",
            f"Safely delete {len(chosen)} temporary/cache file(s) ({format_bytes(total)})?\n\n"
            "Files currently in use or in protected OS paths will be skipped automatically.",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        res = self.ctx.junk_cleaner.clean_items(chosen)
        QMessageBox.information(self, "Cleanup Complete", str(res["summary"]))
        self.scan_now()
