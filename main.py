"""NEXUS PC — Application entry point."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from core.config import APP_NAME, APP_VERSION, STYLESHEET_PATH
from core.logger import get_logger
from ui.main_window import MainWindow

log = get_logger("main")


def load_stylesheet() -> str:
    if STYLESHEET_PATH.exists():
        return STYLESHEET_PATH.read_text(encoding="utf-8")
    # Support PyInstaller frozen bundle
    if hasattr(sys, "_MEIPASS"):
        bundled = Path(sys._MEIPASS) / "assets" / "style.qss"  # type: ignore[attr-defined]
        if bundled.exists():
            return bundled.read_text(encoding="utf-8")
    return ""


def main() -> int:
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setStyle("Fusion")

    qss = load_stylesheet()
    if qss:
        app.setStyleSheet(qss)

    log.info("Starting %s v%s", APP_NAME, APP_VERSION)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
