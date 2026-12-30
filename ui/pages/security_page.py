"""Smart Security Center page: Microsoft Defender integration, heuristic triage, startup audit, and Quarantine."""

from __future__ import annotations

import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.platform_utils import format_bytes
from core.security_center import SecurityFinding
from ui.context import AppContext
from ui.widgets.cards import StatusPill


class _ScanWorker(QThread):
    finished_scan = Signal(dict)

    def __init__(self, fn, *args, **kwargs) -> None:
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs

    def run(self) -> None:
        res = self._fn(*self._args, **self._kwargs)
        self.finished_scan.emit(res)


class SecurityPage(QWidget):
    """Real Microsoft Defender + heuristic triage + startup audit + safe Quarantine vault."""

    findings_updated = Signal(int)

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._findings: list[SecurityFinding] = []
        self._worker: _ScanWorker | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        # Defender Status Card
        status_card = QFrame()
        status_card.setObjectName("heroCard")
        sl = QHBoxLayout(status_card)
        sl.setContentsMargins(20, 16, 20, 16)
        sl.setSpacing(16)

        info_col = QVBoxLayout()
        title_row = QHBoxLayout()
        t = QLabel("Smart Security Center")
        t.setStyleSheet("font-size: 17px; font-weight: 700; color: #F8FAFC;")
        title_row.addWidget(t)
        self.defender_pill = StatusPill("Checking Defender...", "info")
        title_row.addWidget(self.defender_pill)
        title_row.addStretch()
        info_col.addLayout(title_row)

        self.defender_msg = QLabel("Querying Microsoft Defender status...")
        self.defender_msg.setObjectName("mutedText")
        self.defender_msg.setWordWrap(True)
        info_col.addWidget(self.defender_msg)

        disclaimer = QLabel(
            "Malware detection relies on Microsoft Defender. Heuristic file triage highlights risky indicators "
            "(double extensions, packed binaries, suspicious scripts) and is NOT a standalone antivirus."
        )
        disclaimer.setStyleSheet("font-size: 11px; color: #94A3B8;")
        disclaimer.setWordWrap(True)
        info_col.addWidget(disclaimer)
        sl.addLayout(info_col, 1)

        btn_col = QVBoxLayout()
        btn_col.setSpacing(8)
        self.def_quick_btn = QPushButton("Defender Quick Scan")
        self.def_quick_btn.setObjectName("primaryBtn")
        self.def_quick_btn.clicked.connect(lambda: self._start_defender_scan("quick"))
        btn_col.addWidget(self.def_quick_btn)

        self.custom_btn = QPushButton("Scan Folder / File...")
        self.custom_btn.clicked.connect(self._scan_custom_folder)
        btn_col.addWidget(self.custom_btn)

        self.audit_btn = QPushButton("Audit Startup Entries")
        self.audit_btn.clicked.connect(self._audit_startup)
        btn_col.addWidget(self.audit_btn)
        sl.addLayout(btn_col)
        layout.addWidget(status_card)

        self.progress_lbl = QLabel("")
        self.progress_lbl.setStyleSheet("color: #38BDF8; font-weight: 600;")
        layout.addWidget(self.progress_lbl)

        # Tabs: Scan Findings | Quarantine Vault | Scan History
        tabs = QTabWidget()

        # Tab 1: Findings
        findings_tab = QWidget()
        fl = QVBoxLayout(findings_tab)
        fl.setContentsMargins(12, 12, 12, 12)
        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(["Name", "Severity", "Category", "Engine", "Reason", "Path"])
        self.findings_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setAlternatingRowColors(True)
        fl.addWidget(self.findings_table, 1)

        f_btns = QHBoxLayout()
        self.q_btn = QPushButton("Quarantine Selected File")
        self.q_btn.setObjectName("dangerBtn")
        self.q_btn.clicked.connect(self._quarantine_selected)
        f_btns.addWidget(self.q_btn)
        clear_f = QPushButton("Clear Results")
        clear_f.clicked.connect(self._clear_findings)
        f_btns.addWidget(clear_f)
        f_btns.addStretch()
        fl.addLayout(f_btns)
        tabs.addTab(findings_tab, "Scan Findings")

        # Tab 2: Quarantine
        q_tab = QWidget()
        ql = QVBoxLayout(q_tab)
        ql.setContentsMargins(12, 12, 12, 12)
        self.q_table = QTableWidget(0, 5)
        self.q_table.setHorizontalHeaderLabels(["Date", "Original Path", "Severity", "Size", "Reason"])
        self.q_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.q_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.q_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.q_table.setAlternatingRowColors(True)
        ql.addWidget(self.q_table, 1)

        q_btns = QHBoxLayout()
        restore_btn = QPushButton("Restore Selected")
        restore_btn.setObjectName("successBtn")
        restore_btn.clicked.connect(self._restore_quarantined)
        q_btns.addWidget(restore_btn)
        del_btn = QPushButton("Delete Permanently")
        del_btn.setObjectName("dangerBtn")
        del_btn.clicked.connect(self._delete_quarantined)
        q_btns.addWidget(del_btn)
        q_btns.addStretch()
        ql.addLayout(q_btns)
        tabs.addTab(q_tab, "Quarantine Vault")

        # Tab 3: History
        h_tab = QWidget()
        hl = QVBoxLayout(h_tab)
        hl.setContentsMargins(12, 12, 12, 12)
        self.hist_table = QTableWidget(0, 6)
        self.hist_table.setHorizontalHeaderLabels(["Date", "Type", "Engine", "Target", "Findings", "Status"])
        self.hist_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.hist_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.hist_table.setAlternatingRowColors(True)
        hl.addWidget(self.hist_table, 1)
        tabs.addTab(h_tab, "Scan History")

        layout.addWidget(tabs, 1)
        self.refresh_status()

    def refresh_status(self) -> tuple[str, str, bool | None]:
        st = self.ctx.security.get_defender_status()
        if not st.available:
            self.defender_pill.set_tone("warn", "Defender N/A")
            self.defender_msg.setText(st.message)
            tone, label, healthy = "warn", "Heuristic Only", None
        elif st.realtime_protection:
            age = f" · Sigs {st.antivirus_signature_age_days}d old" if st.antivirus_signature_age_days is not None else ""
            self.defender_pill.set_tone("ok", "Defender Active")
            self.defender_msg.setText(f"{st.message} (Engine {st.engine_version}{age})")
            tone, label, healthy = "ok", "Protected", True
        else:
            self.defender_pill.set_tone("danger", "Attention Needed")
            self.defender_msg.setText(st.message)
            tone, label, healthy = "danger", "At Risk", False
        self._refresh_quarantine()
        self._refresh_history()
        return label, tone, healthy

    def _set_busy(self, busy: bool, msg: str = "") -> None:
        self.def_quick_btn.setEnabled(not busy)
        self.custom_btn.setEnabled(not busy)
        self.audit_btn.setEnabled(not busy)
        self.progress_lbl.setText(msg)

    def _start_defender_scan(self, scan_type: str) -> None:
        self._set_busy(True, f"Running Microsoft Defender {scan_type} scan...")
        self._worker = _ScanWorker(self.ctx.security.run_defender_scan, scan_type)
        self._worker.finished_scan.connect(self._on_scan_done)
        self._worker.start()

    def _scan_custom_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Scan")
        if not folder:
            return
        self._set_busy(True, f"Scanning '{Path(folder).name}' with heuristic triage...")
        self._worker = _ScanWorker(self.ctx.security.scan_path_heuristic, folder)
        self._worker.finished_scan.connect(self._on_scan_done)
        self._worker.start()

    def _audit_startup(self) -> None:
        findings = self.ctx.security.audit_startup_entries()
        self._findings = findings
        self._render_findings()
        self.findings_updated.emit(len(findings))
        self.progress_lbl.setText(f"Startup security audit finished: {len(findings)} suspicious item(s) flagged.")
        note = self.ctx.notifier.notify_scan_complete(len(findings), "Startup Security Audit")
        if note and self.ctx.notify_ui:
            self.ctx.notify_ui(note.title, note.message, note.severity)

    def _on_scan_done(self, res: dict) -> None:
        self._set_busy(False, "")
        findings = res.get("findings") or []
        self._findings = findings
        self._render_findings()
        self.findings_updated.emit(len(findings))
        self._refresh_history()
        msg = res.get("message") or res.get("output") or "Scan finished."
        self.progress_lbl.setText(msg.splitlines()[0][:180])
        engine = str(res.get("engine", "Security Scan"))
        note = self.ctx.notifier.notify_scan_complete(len(findings), engine)
        if note and self.ctx.notify_ui:
            self.ctx.notify_ui(note.title, note.message, note.severity)
        if not res.get("ok") and "not available" in msg.lower():
            QMessageBox.information(self, "Microsoft Defender Not Available", msg)

    def _render_findings(self) -> None:
        sev_colors = {
            "critical": QColor("#EF4444"),
            "high": QColor("#F97316"),
            "medium": QColor("#F59E0B"),
            "low": QColor("#38BDF8"),
            "info": QColor("#94A3B8"),
        }
        self.findings_table.setRowCount(len(self._findings))
        for r, f in enumerate(self._findings):
            self.findings_table.setItem(r, 0, QTableWidgetItem(f.name))
            si = QTableWidgetItem(f.severity.upper())
            si.setForeground(sev_colors.get(f.severity, QColor("#E2E8F0")))
            self.findings_table.setItem(r, 1, si)
            self.findings_table.setItem(r, 2, QTableWidgetItem(f.classification.upper()))
            self.findings_table.setItem(r, 3, QTableWidgetItem(f.engine))
            self.findings_table.setItem(r, 4, QTableWidgetItem(f.reason))
            self.findings_table.setItem(r, 5, QTableWidgetItem(f.path))

    def _clear_findings(self) -> None:
        self._findings.clear()
        self._render_findings()
        self.findings_updated.emit(0)

    def _quarantine_selected(self) -> None:
        row = self.findings_table.currentRow()
        if row < 0 or row >= len(self._findings):
            QMessageBox.information(self, "Select Item", "Select a finding row first.")
            return
        f = self._findings[row]
        if not f.quarantinable:
            QMessageBox.information(self, "Not Quarantinable", "This item is managed by Defender or is a startup entry. Review it directly in its module.")
            return
        reply = QMessageBox.question(
            self,
            "Quarantine File",
            f"Safely move '{f.name}' into the Quarantine Vault?\n\nPath: {f.path}\nReason: {f.reason}\n\nYou can restore it later if needed.",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = self.ctx.security.quarantine_file(f.path, severity=f.severity, reason=f.reason)
        if ok:
            self._findings.pop(row)
            self._render_findings()
            self._refresh_quarantine()
            self.findings_updated.emit(len(self._findings))
            QMessageBox.information(self, "Quarantined", msg)
        else:
            QMessageBox.warning(self, "Quarantine Failed", msg)

    def _refresh_quarantine(self) -> None:
        items = self.ctx.db.get_quarantine_items(active_only=True)
        self._q_items = items
        self.q_table.setRowCount(len(items))
        for r, it in enumerate(items):
            ts = datetime.datetime.fromtimestamp(it["timestamp"]).strftime("%Y-%m-%d %H:%M")
            self.q_table.setItem(r, 0, QTableWidgetItem(ts))
            self.q_table.setItem(r, 1, QTableWidgetItem(it["original_path"]))
            self.q_table.setItem(r, 2, QTableWidgetItem(str(it["severity"]).upper()))
            self.q_table.setItem(r, 3, QTableWidgetItem(format_bytes(float(it["file_size"]))))
            self.q_table.setItem(r, 4, QTableWidgetItem(it["reason"]))

    def _restore_quarantined(self) -> None:
        row = self.q_table.currentRow()
        if row < 0 or row >= len(getattr(self, "_q_items", [])):
            return
        it = self._q_items[row]
        ok, msg = self.ctx.security.restore_quarantined_item(int(it["id"]))
        QMessageBox.information(self, "Restore", msg) if ok else QMessageBox.warning(self, "Failed", msg)
        self._refresh_quarantine()

    def _delete_quarantined(self) -> None:
        row = self.q_table.currentRow()
        if row < 0 or row >= len(getattr(self, "_q_items", [])):
            return
        it = self._q_items[row]
        reply = QMessageBox.question(
            self,
            "Delete Permanently",
            f"Permanently delete '{Path(it['original_path']).name}' from Quarantine?\nThis cannot be undone.",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = self.ctx.security.delete_quarantined_item(int(it["id"]))
        QMessageBox.information(self, "Deleted", msg) if ok else QMessageBox.warning(self, "Failed", msg)
        self._refresh_quarantine()

    def _refresh_history(self) -> None:
        rows = self.ctx.db.get_scan_history(limit=30)
        self.hist_table.setRowCount(len(rows))
        for r, h in enumerate(rows):
            ts = datetime.datetime.fromtimestamp(h["timestamp"]).strftime("%Y-%m-%d %H:%M")
            self.hist_table.setItem(r, 0, QTableWidgetItem(ts))
            self.hist_table.setItem(r, 1, QTableWidgetItem(h["scan_type"]))
            self.hist_table.setItem(r, 2, QTableWidgetItem(h["engine"]))
            self.hist_table.setItem(r, 3, QTableWidgetItem(h["target_path"]))
            self.hist_table.setItem(r, 4, QTableWidgetItem(str(h["findings_count"])))
            self.hist_table.setItem(r, 5, QTableWidgetItem(h["status"]))
