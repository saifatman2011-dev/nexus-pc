"""Offscreen PySide6 smoke test verifying MainWindow, all 9 pages, and QuickBoostDialog."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from core.database import Database
from ui.main_window import MainWindow
from ui.widgets.dialogs import QuickBoostDialog


def test_main_window_all_pages_smoke(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    db = Database(tmp_path / "ui_test.db")
    win = MainWindow(db=db, enable_timer=False)
    win.show()
    app.processEvents()

    for page_key in (
        "dashboard",
        "booster",
        "processes",
        "startup",
        "security",
        "monitor",
        "cleaner",
        "vpn",
        "settings",
    ):
        win.navigate_to(page_key)
        app.processEvents()
        assert win.stack.currentWidget() is win._pages[page_key]

    # Exercise QuickBoostDialog construction & analysis
    dlg = QuickBoostDialog(win.booster, parent=win)
    app.processEvents()
    dlg.close()

    # Exercise cleaner dry-run and telemetry tick
    win.tick_telemetry()
    app.processEvents()

    win._quit_app()
    app.processEvents()
