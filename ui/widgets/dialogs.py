"""Interactive dialogs for Quick Boost workflow, safe process closing, and VPN profile import."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core.performance_booster import BoostPlan, BoostResult, PerformanceBooster
from core.platform_utils import format_bytes
from ui.widgets.cards import StatusPill


class QuickBoostDialog(QDialog):
    """Guided Quick Boost dialog: Analyze -> Propose -> Confirm -> Execute -> Results."""

    def __init__(self, booster: PerformanceBooster, parent=None) -> None:
        super().__init__(parent)
        self.booster = booster
        self.setWindowTitle("NEXUS PC — Quick Boost")
        self.setMinimumSize(640, 480)
        self._plan: BoostPlan | None = None
        self._checkboxes: dict[str, QCheckBox] = {}
        self._executed = False

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        self.header = QLabel("Quick Boost — System Analysis")
        self.header.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        root.addWidget(self.header)

        self.sub = QLabel(
            "Review every proposed optimization below. Essential Windows processes, drivers, and security tools are never touched."
        )
        self.sub.setWordWrap(True)
        self.sub.setObjectName("mutedText")
        root.addWidget(self.sub)

        # Scroll list for actions / results
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.list_container = QWidget()
        self.list_layout = QVBoxLayout(self.list_container)
        self.list_layout.setContentsMargins(4, 4, 4, 4)
        self.list_layout.setSpacing(8)
        self.scroll.setWidget(self.list_container)
        root.addWidget(self.scroll, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(self.cancel_btn)

        self.apply_btn = QPushButton("Apply Approved Optimizations")
        self.apply_btn.setObjectName("boostBtn")
        self.apply_btn.clicked.connect(self._on_apply)
        btn_row.addWidget(self.apply_btn)
        root.addLayout(btn_row)

        self._run_analysis()

    def _clear_list(self) -> None:
        while self.list_layout.count():
            item = self.list_layout.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()

    def _run_analysis(self) -> None:
        self._clear_list()
        self._checkboxes.clear()
        plan = self.booster.analyze()
        self._plan = plan
        self.sub.setText(
            f"Current snapshot: CPU {plan.cpu_before_pct:.1f}%  |  RAM {plan.ram_before_pct:.1f}%  |  "
            f"Disk {plan.disk_before_pct:.1f}%. Select which actions you approve:"
        )

        if not plan.actions:
            empty = QLabel("Your system is already clean — no urgent safe optimizations were detected.")
            empty.setStyleSheet("color: #10B981; font-size: 14px; padding: 24px;")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty.setWordWrap(True)
            self.list_layout.addWidget(empty)
            self.apply_btn.setEnabled(False)
            self.cancel_btn.setText("Close")
            return

        for act in plan.actions:
            card = QFrame()
            card.setObjectName("subCard")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(12, 10, 12, 10)
            cl.setSpacing(4)

            top = QHBoxLayout()
            cb = QCheckBox(act.title)
            cb.setChecked(act.default_checked)
            cb.setStyleSheet("font-weight: 600; color: #F1F5F9;")
            top.addWidget(cb, 1)
            pill = StatusPill(act.impact, "info" if act.risk_level == "low" else "warn")
            top.addWidget(pill)
            cl.addLayout(top)

            desc = QLabel(act.description)
            desc.setObjectName("mutedText")
            desc.setWordWrap(True)
            cl.addWidget(desc)

            self._checkboxes[act.action_id] = cb
            self.list_layout.addWidget(card)

        self.list_layout.addStretch()

    def _on_apply(self) -> None:
        if self._executed:
            self.accept()
            return
        if not self._plan:
            self.reject()
            return
        selected = {aid for aid, cb in self._checkboxes.items() if cb.isChecked()}
        if not selected:
            self.sub.setText("Please select at least one optimization action or click Cancel.")
            return

        result: BoostResult = self.booster.execute(self._plan, selected)
        self._executed = True
        self._clear_list()
        self.header.setText("Quick Boost Complete")
        self.sub.setText(
            f"Executed {result.executed_count} action(s), {result.failed_count} failed. "
            f"Freed {format_bytes(result.freed_disk_bytes)} disk."
        )

        metrics = QFrame()
        metrics.setObjectName("subCard")
        ml = QHBoxLayout(metrics)
        ml.setContentsMargins(14, 12, 14, 12)
        ml.addWidget(QLabel(f"RAM: {result.ram_before_pct:.1f}% → {result.ram_after_pct:.1f}%"))
        ml.addStretch()
        ml.addWidget(QLabel(f"CPU: {result.cpu_before_pct:.1f}% → {result.cpu_after_pct:.1f}%"))
        ml.addStretch()
        ml.addWidget(QLabel(f"Disk Freed: {format_bytes(result.freed_disk_bytes)}"))
        self.list_layout.addWidget(metrics)

        log_box = QPlainTextEdit("\n".join(f"• {m}" for m in result.messages) or "Done.")
        log_box.setReadOnly(True)
        self.list_layout.addWidget(log_box, 1)

        self.cancel_btn.hide()
        self.apply_btn.setText("Done")


class ProcessConfirmDialog(QDialog):
    """Explains what an application does before allowing the user to terminate it."""

    def __init__(self, detail: dict, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Confirm Application Close")
        self.setMinimumWidth(480)
        self.force_checked = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        title = QLabel(f"Close {detail.get('name')} (PID {detail.get('pid')})?")
        title.setStyleSheet("font-size: 16px; font-weight: 700; color: #F8FAFC;")
        layout.addWidget(title)

        cls = str(detail.get("classification", "unknown"))
        tone = "ok" if cls == "trusted" else ("danger" if cls == "pua" else "warn")
        layout.addWidget(StatusPill(f"Classification: {cls.upper()}", tone), 0, Qt.AlignmentFlag.AlignLeft)

        form = QFormLayout()
        form.setSpacing(6)
        desc = QLabel(str(detail.get("description", "")))
        desc.setWordWrap(True)
        exe = QLabel(str(detail.get("exe_path", "Unavailable")))
        exe.setWordWrap(True)
        exe.setObjectName("mutedText")
        mem = QLabel(format_bytes(float(detail.get("memory_bytes", 0))))
        form.addRow("Purpose:", desc)
        form.addRow("Location:", exe)
        form.addRow("Memory:", mem)
        layout.addLayout(form)

        warn = QLabel("Unsaved work in this application may be lost. Prefer saving and closing normally first.")
        warn.setWordWrap(True)
        warn.setStyleSheet("color: #FCD34D; font-size: 12px;")
        layout.addWidget(warn)

        self.force_cb = QCheckBox("Force close immediately if unresponsive")
        layout.addWidget(self.force_cb)

        btns = QHBoxLayout()
        btns.addStretch()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        btns.addWidget(cancel)

        confirm = QPushButton("Close Application")
        confirm.setObjectName("dangerBtn")
        confirm.clicked.connect(self._accept)
        btns.addWidget(confirm)
        layout.addLayout(btns)

    def _accept(self) -> None:
        self.force_checked = self.force_cb.isChecked()
        self.accept()


class AddVpnProfileDialog(QDialog):
    """Secure configuration screen to import a real WireGuard (.conf) or OpenVPN (.ovpn) file."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Import VPN Configuration")
        self.setMinimumWidth(480)
        self.result_data: dict | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        info = QLabel(
            "Import a legitimate WireGuard (.conf) or OpenVPN (.ovpn) profile exported from your VPN provider. "
            "NEXUS PC stores profiles locally with restricted permissions and never logs credentials."
        )
        info.setWordWrap(True)
        info.setObjectName("mutedText")
        layout.addWidget(info)

        form = QFormLayout()
        form.setSpacing(10)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("e.g. Home_WireGuard or EU_Office")
        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["WireGuard", "OpenVPN"])
        self.loc_edit = QLineEdit()
        self.loc_edit.setPlaceholderText("e.g. Frankfurt, DE / Mumbai, IN")

        file_row = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Select .conf or .ovpn file...")
        browse = QPushButton("Browse...")
        browse.clicked.connect(self._browse)
        file_row.addWidget(self.path_edit, 1)
        file_row.addWidget(browse)

        self.auto_cb = QCheckBox("Auto-reconnect if tunnel drops")
        self.ks_cb = QCheckBox("Mark kill switch preference (enforced by provider/firewall config)")

        form.addRow("Profile Name:", self.name_edit)
        form.addRow("Protocol:", self.proto_combo)
        form.addRow("Server Location:", self.loc_edit)
        form.addRow("Config File:", file_row)
        layout.addLayout(form)
        layout.addWidget(self.auto_cb)
        layout.addWidget(self.ks_cb)

        btns = QHBoxLayout()
        btns.addStretch()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        save = QPushButton("Import Profile")
        save.setObjectName("primaryBtn")
        save.clicked.connect(self._save)
        btns.addWidget(cancel)
        btns.addWidget(save)
        layout.addLayout(btns)

    def _browse(self) -> None:
        ext_filter = "VPN Configs (*.conf *.ovpn);;All Files (*)"
        path, _ = QFileDialog.getOpenFileName(self, "Select VPN Configuration", "", ext_filter)
        if path:
            self.path_edit.setText(path)
            if path.lower().endswith(".ovpn"):
                self.proto_combo.setCurrentText("OpenVPN")
            elif path.lower().endswith(".conf"):
                self.proto_combo.setCurrentText("WireGuard")

    def _save(self) -> None:
        self.result_data = {
            "name": self.name_edit.text().strip(),
            "protocol": self.proto_combo.currentText().lower(),
            "location": self.loc_edit.text().strip() or "Custom",
            "path": self.path_edit.text().strip(),
            "auto_reconnect": self.auto_cb.isChecked(),
            "kill_switch": self.ks_cb.isChecked(),
        }
        self.accept()
