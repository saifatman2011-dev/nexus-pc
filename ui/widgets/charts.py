"""Smooth custom QPainter real-time line/area charts and per-core CPU bar chart."""

from __future__ import annotations

from collections import deque

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QFrame, QSizePolicy


class LiveLineChart(QFrame):
    """Anti-aliased real-time scrolling area chart supporting 1 or 2 series."""

    def __init__(
        self,
        title: str,
        max_points: int = 60,
        y_max: float = 100.0,
        unit: str = "%",
        auto_scale: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self.title = title
        self.max_points = max_points
        self.y_max = y_max
        self.unit = unit
        self.auto_scale = auto_scale
        self._series: list[dict] = []
        self.setMinimumHeight(180)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def add_series(self, label: str, color: str) -> None:
        self._series.append({
            "label": label,
            "color": QColor(color),
            "data": deque([0.0] * self.max_points, maxlen=self.max_points),
        })

    def push_values(self, *values: float) -> None:
        for idx, val in enumerate(values):
            if idx < len(self._series):
                self._series[idx]["data"].append(max(0.0, float(val)))
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        pad_l, pad_r, pad_t, pad_b = 44, 16, 38, 18
        plot = QRectF(pad_l, pad_t, max(10, w - pad_l - pad_r), max(10, h - pad_t - pad_b))

        # Title
        title_font = QFont()
        title_font.setPointSize(11)
        title_font.setBold(True)
        painter.setFont(title_font)
        painter.setPen(QColor("#F1F5F9"))
        painter.drawText(QRectF(14, 10, w - 180, 22), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, self.title)

        # Legend
        leg_font = QFont()
        leg_font.setPointSize(9)
        painter.setFont(leg_font)
        lx = w - 16
        for s in reversed(self._series):
            val = s["data"][-1] if s["data"] else 0.0
            txt = f"{s['label']}: {val:.1f}{self.unit}"
            fm = painter.fontMetrics()
            tw = fm.horizontalAdvance(txt) + 18
            lx -= tw
            painter.setBrush(s["color"])
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(QPointF(lx + 4, 21), 4, 4)
            painter.setPen(QColor("#CBD5E1"))
            painter.drawText(QRectF(lx + 12, 10, tw - 12, 22), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, txt)
            lx -= 8

        # Compute Y scale
        top_val = self.y_max
        if self.auto_scale:
            max_seen = 1.0
            for s in self._series:
                if s["data"]:
                    max_seen = max(max_seen, max(s["data"]))
            top_val = max(10.0, max_seen * 1.25)

        # Grid lines + Y axis labels
        grid_pen = QPen(QColor("#1E293B"), 1, Qt.PenStyle.DashLine)
        label_font = QFont()
        label_font.setPointSize(8)
        painter.setFont(label_font)
        for i in range(5):
            frac = i / 4.0
            y = plot.bottom() - frac * plot.height()
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(QColor("#64748B"))
            lbl = f"{top_val * frac:.0f}"
            painter.drawText(QRectF(4, y - 8, pad_l - 10, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, lbl)

        # Plot each series
        for s in self._series:
            pts = list(s["data"])
            if len(pts) < 2:
                continue
            line_path = QPainterPath()
            area_path = QPainterPath()
            step_x = plot.width() / (len(pts) - 1)
            for i, val in enumerate(pts):
                x = plot.left() + i * step_x
                norm = min(1.0, max(0.0, val / top_val))
                y = plot.bottom() - norm * plot.height()
                if i == 0:
                    line_path.moveTo(x, y)
                    area_path.moveTo(x, plot.bottom())
                    area_path.lineTo(x, y)
                else:
                    line_path.lineTo(x, y)
                    area_path.lineTo(x, y)
            area_path.lineTo(plot.right(), plot.bottom())
            area_path.closeSubpath()

            col: QColor = s["color"]
            grad = QLinearGradient(0, plot.top(), 0, plot.bottom())
            c_top = QColor(col)
            c_top.setAlpha(72)
            c_bot = QColor(col)
            c_bot.setAlpha(4)
            grad.setColorAt(0.0, c_top)
            grad.setColorAt(1.0, c_bot)
            painter.fillPath(area_path, grad)

            pen = QPen(col, 2.2)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)
            painter.drawPath(line_path)

        painter.end()


class CoreBarChart(QFrame):
    """Per-logical-core CPU utilization bar visualizer."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self._cores: list[float] = []
        self.setMinimumHeight(140)

    def set_cores(self, cores: list[float]) -> None:
        self._cores = list(cores)
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        painter.setPen(QColor("#F1F5F9"))
        f = QFont()
        f.setPointSize(11)
        f.setBold(True)
        painter.setFont(f)
        painter.drawText(QRectF(14, 10, 260, 22), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, "Per-Core CPU Load")

        if not self._cores:
            painter.setPen(QColor("#64748B"))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Waiting for CPU core telemetry...")
            painter.end()
            return

        pad_x, pad_t, pad_b = 16, 40, 24
        plot_w = max(20, self.width() - pad_x * 2)
        plot_h = max(20, self.height() - pad_t - pad_b)
        n = len(self._cores)
        gap = 6
        bar_w = max(6.0, (plot_w - gap * (n - 1)) / n)

        small = QFont()
        small.setPointSize(8)
        painter.setFont(small)

        for i, val in enumerate(self._cores):
            x = pad_x + i * (bar_w + gap)
            # Track
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#1E293B"))
            painter.drawRoundedRect(QRectF(x, pad_t, bar_w, plot_h), 4, 4)
            # Fill
            frac = min(1.0, max(0.0, val / 100.0))
            bh = plot_h * frac
            col = QColor("#EF4444") if val >= 85 else (QColor("#F59E0B") if val >= 65 else QColor("#38BDF8"))
            painter.setBrush(col)
            painter.drawRoundedRect(QRectF(x, pad_t + (plot_h - bh), bar_w, bh), 4, 4)
            # Core label
            painter.setPen(QColor("#64748B"))
            painter.drawText(QRectF(x - 2, pad_t + plot_h + 4, bar_w + 4, 16), Qt.AlignmentFlag.AlignCenter, f"C{i}")

        painter.end()
