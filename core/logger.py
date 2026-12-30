"""Rotating file logger for NEXUS PC diagnostics."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from core.config import LOG_DIR

_LOGGER_NAME = "nexus_pc"


def get_logger(name: str | None = None) -> logging.Logger:
    """Return the configured application logger (or a child logger)."""
    root = logging.getLogger(_LOGGER_NAME)
    if not root.handlers:
        root.setLevel(logging.INFO)
        log_file = LOG_DIR / "nexus_pc.log"
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            str(log_file), maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        fmt = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(fmt)
        root.addHandler(handler)
    return root if not name else root.getChild(name)


def read_recent_logs(max_lines: int = 200) -> str:
    """Return the tail of the rotating log file safely."""
    log_file: Path = LOG_DIR / "nexus_pc.log"
    if not log_file.exists():
        return "No log entries yet."
    try:
        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])
    except OSError as exc:
        return f"Unable to read logs: {exc}"
