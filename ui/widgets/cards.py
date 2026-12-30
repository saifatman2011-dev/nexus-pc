"""Modern rounded metric cards, status pills, and animated PC health ring gauge."""

from __future__ import annotations

from PySide6.QtCore import Property, QEasingCurve, QPropertyAnimation, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QSizePolicy,
    QVBoxLayout,
)

from ui.icons import render_svg_pixmap


class HealthRingWidget(QFrame):
    """Animated circular progress gauge representing overall PC Health Score (0–100)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._score: float = 0.0
        self._target_score: float = 0.0
        self._label: str = "Analyzing..."
        self.setMinimumSize(172, 172)
        self.setMaximumSize(200, 200)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.setStyleSheet("background: transparent; border: none;")

        self._anim = QPropertyAnimation(self, b"displayScore", self)
        self._anim.setDuration(480)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def get_display_score(self) -> float:
        return self._score

    def set_display_score(self, val: float) -> None:
        self._score = float(val)
        self.update()

    displayScore = Property(float, get_display_score, set_display_score)

    def set_health(self, score: int, label: str) -> None:
        clamped = max(0, min(100, int(score)))
        self._label = label
        if abs(clamped - self._target_score) >= 0.5:
            self._target_score = float(clamped)
            self._anim.stop()
            self._anim.setStartValue(self._score)
            self._anim.setEndValue(self._target_score)
            self._anim.start()
        else:
            self.update()

    def _accent_colors(self) -> tuple[QColor, QColor]:
        if self._score >= 85:
            return QColor("#10B981"), QColor("#38BDF8")
        if self._score >= 65:
            return QColor("#38BDF8"), QColor("#6366F1")
        if self._score >= 45:
            return QColor("#F59E0B"), QColor("#F97316")
        return QColor("#EF4444"), QColor("#F43F5E")

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        side = min(self.width(), self.height())
        margin = 14
        rect = QRectF(
            (self.width() - side) / 2 + margin,
            (self.height() - side) / 2 + margin,
            side - margin * 2,
            side - margin * 2,
        )

        # Track
        track_pen = QPen(QColor("#1E293B"), 12, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(track_pen)
        painter.drawArc(rect, 0, 360 * 16)

        # Value arc
        c1, c2 = self._accent_colors()
        grad = QLinearGradient(rect.topLeft(), rect.bottomRight())
        grad.setColorAt(0.0, c1)
        grad.setColorAt(1.0, c2)
        val_pen = QPen(grad, 12, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(val_pen)
        span = int(-(self._score / 100.0) * 360 * 16)
        painter.drawArc(rect, 90 * 16, span)

        # Score text
        painter.setPen(QColor("#F8FAFC"))
        score_font = QFont()
        score_font.setPointSize(28)
        score_font.setBold(True)
        painter.setFont(score_font)
        painter.drawText(rect.adjusted(0, -14, 0, 0), Qt.AlignmentFlag.AlignCenter, f"{int(round(self._score))}")

        # Subtitle label
        painter.setPen(c1)
        sub_font = QFont()
        sub_font.setPointSize(10)
        sub_font.setBold(True)
        painter.setFont(sub_font)
        painter.drawText(rect.adjusted(0, 38, 0, 0), Qt.AlignmentFlag.AlignCenter, self._label.upper())

        painter.end()


class MetricCard(QFrame):
    """Reusable dashboard stat card with icon, title, value, subtitle, and optional bar."""

    def __init__(
        self,
        title: str,
        icon_name: str,
        accent: str = "#38BDF8",
        show_progress: bool = True,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("metricCard")
        self.accent = accent

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        self.icon_label = QLabel()
        self.icon_label.setPixmap(render_svg_pixmap(icon_name, color=accent, size=18))
        self.icon_label.setFixedSize(22, 22)
        top.addWidget(self.icon_label)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("metricLabel")
        top.addWidget(self.title_label)
        top.addStretch()
        layout.addLayout(top)

        self.value_label = QLabel("—")
        self.value_label.setObjectName("metricValue")
        layout.addWidget(self.value_label)

        self.sub_label = QLabel("")
        self.sub_label.setObjectName("metricSub")
        self.sub_label.setWordWrap(True)
        layout.addWidget(self.sub_label)

        self.progress: QProgressBar | None = None
        if show_progress:
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setFixedHeight(7)
            bar.setStyleSheet(
                f"QProgressBar::chunk {{ background-color: {accent}; border-radius: 3px; }}"
            )
            layout.addWidget(bar)
            self.progress = bar

    def set_data(self, value: str, subtitle: str = "", percent: float | None = None, accent: str | None = None) -> None:
        self.value_label.setText(value)
        if subtitle is not None:
            self.sub_label.setText(subtitle)
        if self.progress is not None and percent is not None:
            p = max(0, min(100, int(round(percent))))
            self.progress.setValue(p)
            color = accent or self.accent
            if percent >= 90:
                color = "#EF4444"
            elif percent >= 78:
                color = "#F59E0B"
            self.progress.setStyleSheet(
                f"QProgressBar::chunk {{ background-color: {color}; border-radius: 3px; }}"
            )


class StatusPill(QLabel):
    """Compact colored status badge."""

    _PALETTE = {
        "ok": ("#10B981", "rgba(16, 185, 129, 0.16)"),
        "info": ("#38BDF8", "rgba(56, 189, 248, 0.16)"),
        "warn": ("#F59E0B", "rgba(245, 158, 11, 0.16)"),
        "danger": ("#EF4444", "rgba(239, 68, 68, 0.18)"),
        "muted": ("#94A3B8", "rgba(148, 163, 184, 0.14)"),
    }

    def __init__(self, text: str = "", tone: str = "muted", parent=None) -> None:
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_tone(tone, text)

    def set_tone(self, tone: str, text: str | None = None) -> None:
        if text is not None:
            self.setText(text)
        fg, bg = self._PALETTE.get(tone, self._PALETTE["muted"])
        self.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {fg}; "
            "border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )
