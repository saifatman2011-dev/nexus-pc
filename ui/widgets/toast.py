"""In-app floating toast notification banner."""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout


class ToastBanner(QFrame):
    """Non-intrusive dismissible toast notification shown inside the main window."""

    _BORDER = {
        "info": "#38BDF8",
        "warning": "#F59E0B",
        "critical": "#EF4444",
        "success": "#10B981",
    }

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("toastBanner")
        self.setFixedWidth(360)
        self.hide()

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 10, 10)
        layout.setSpacing(10)

        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        self.title_lbl = QLabel("")
        self.title_lbl.setStyleSheet("font-weight: 700; color: #F8FAFC; font-size: 13px;")
        self.msg_lbl = QLabel("")
        self.msg_lbl.setWordWrap(True)
        self.msg_lbl.setStyleSheet("color: #CBD5E1; font-size: 12px;")
        text_col.addWidget(self.title_lbl)
        text_col.addWidget(self.msg_lbl)
        layout.addLayout(text_col, 1)

        close_btn = QPushButton("×")
        close_btn.setFixedSize(26, 26)
        close_btn.setStyleSheet("background: transparent; border: none; color: #94A3B8; font-size: 16px;")
        close_btn.clicked.connect(self.hide)
        layout.addWidget(close_btn, 0, Qt.AlignmentFlag.AlignTop)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def show_message(self, title: str, message: str, severity: str = "info", duration_ms: int = 5000) -> None:
        border = self._BORDER.get(severity, "#38BDF8")
        self.setStyleSheet(
            f"QFrame#toastBanner {{ background-color: #132038; border: 1px solid {border}; border-radius: 12px; }}"
        )
        self.title_lbl.setText(title)
        self.msg_lbl.setText(message)
        self.adjustSize()
        if self.parentWidget():
            pw = self.parentWidget().width()
            self.move(max(12, pw - self.width() - 24), 76)
        self.raise_()
        self.show()
        self._timer.start(duration_ms)
