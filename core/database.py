"""SQLite persistence layer for settings, logs, quarantine, scans, startup backups, and VPN profiles."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from core.config import DB_PATH, DEFAULT_SETTINGS


class Database:
    """Thread-safe SQLite database manager for NEXUS PC."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA foreign_keys=ON;

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS action_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    module TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    undo_data TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    scan_type TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    engine TEXT NOT NULL,
                    items_scanned INTEGER NOT NULL DEFAULT 0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    duration_sec REAL NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS quarantine (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    original_path TEXT NOT NULL,
                    quarantine_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'quarantined'
                );

                CREATE TABLE IF NOT EXISTS startup_backups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    entry_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    source TEXT NOT NULL,
                    location TEXT NOT NULL,
                    command TEXT NOT NULL,
                    original_enabled INTEGER NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS startup_baseline (
                    entry_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    first_seen REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS vpn_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    protocol TEXT NOT NULL,
                    location TEXT NOT NULL DEFAULT 'Custom',
                    config_path TEXT NOT NULL,
                    auto_reconnect INTEGER NOT NULL DEFAULT 0,
                    kill_switch INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                """
            )
            now = time.time()
            for key, val in DEFAULT_SETTINGS.items():
                cur.execute(
                    "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, val, now),
                )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Settings ---
    def get_setting(self, key: str, default: str | None = None) -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM settings WHERE key = ?", (key,)
            ).fetchone()
            if row is not None:
                return str(row["value"])
            if default is not None:
                return default
            return DEFAULT_SETTINGS.get(key, "")

    def get_bool(self, key: str, default: bool = False) -> bool:
        val = self.get_setting(key, "true" if default else "false").strip().lower()
        return val in ("1", "true", "yes", "on")

    def get_int(self, key: str, default: int = 0) -> int:
        try:
            return int(self.get_setting(key, str(default)))
        except ValueError:
            return default

    def set_setting(self, key: str, value: Any) -> None:
        if isinstance(value, bool):
            stored = "true" if value else "false"
        else:
            stored = str(value)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, stored, time.time()),
            )
            self._conn.commit()

    def get_all_settings(self) -> dict[str, str]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
            data = dict(DEFAULT_SETTINGS)
            for row in rows:
                data[row["key"]] = row["value"]
            return data

    def reset_settings(self) -> None:
        with self._lock:
            now = time.time()
            self._conn.execute("DELETE FROM settings")
            for key, val in DEFAULT_SETTINGS.items():
                self._conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, val, now),
                )
            self._conn.commit()

    # --- Action Logs ---
    def log_action(
        self,
        module: str,
        action: str,
        target: str = "",
        status: str = "success",
        details: str = "",
        undo_data: dict[str, Any] | None = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO action_logs (timestamp, module, action, target, status, details, undo_data)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    module,
                    action,
                    target,
                    status,
                    details,
                    json.dumps(undo_data) if undo_data else "",
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_action_logs(self, limit: int = 100, module: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if module:
                rows = self._conn.execute(
                    "SELECT * FROM action_logs WHERE module = ? ORDER BY timestamp DESC LIMIT ?",
                    (module, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM action_logs ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # --- Scan History ---
    def add_scan_record(
        self,
        scan_type: str,
        target_path: str,
        engine: str,
        items_scanned: int,
        findings_count: int,
        duration_sec: float,
        status: str,
        summary: str = "",
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO scan_history
                (timestamp, scan_type, target_path, engine, items_scanned, findings_count, duration_sec, status, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    scan_type,
                    target_path,
                    engine,
                    items_scanned,
                    findings_count,
                    duration_sec,
                    status,
                    summary,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_scan_history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scan_history ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Quarantine ---
    def add_quarantine_item(
        self,
        original_path: str,
        quarantine_path: str,
        sha256: str,
        file_size: int,
        severity: str,
        reason: str,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO quarantine
                (timestamp, original_path, quarantine_path, sha256, file_size, severity, reason, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'quarantined')
                """,
                (time.time(), original_path, quarantine_path, sha256, file_size, severity, reason),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_quarantine_items(self, active_only: bool = True) -> list[dict[str, Any]]:
        with self._lock:
            if active_only:
                rows = self._conn.execute(
                    "SELECT * FROM quarantine WHERE status = 'quarantined' ORDER BY timestamp DESC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM quarantine ORDER BY timestamp DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def update_quarantine_status(self, item_id: int, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE quarantine SET status = ? WHERE id = ?", (status, item_id)
            )
            self._conn.commit()

    # --- Startup Backups & Baseline ---
    def add_startup_backup(
        self,
        entry_id: str,
        name: str,
        source: str,
        location: str,
        command: str,
        original_enabled: bool,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO startup_backups
                (timestamp, entry_id, name, source, location, command, original_enabled, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    entry_id,
                    name,
                    source,
                    location,
                    command,
                    1 if original_enabled else 0,
                    json.dumps(metadata or {}),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_startup_backups(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM startup_backups ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_known_startup_ids(self) -> set[str]:
        with self._lock:
            rows = self._conn.execute("SELECT entry_id FROM startup_baseline").fetchall()
            return {str(r["entry_id"]) for r in rows}

    def record_startup_baseline(self, entries: list[tuple[str, str]]) -> None:
        now = time.time()
        with self._lock:
            for entry_id, name in entries:
                self._conn.execute(
                    "INSERT OR IGNORE INTO startup_baseline (entry_id, name, first_seen) VALUES (?, ?, ?)",
                    (entry_id, name, now),
                )
            self._conn.commit()

    # --- VPN Profiles ---
    def add_vpn_profile(
        self,
        name: str,
        protocol: str,
        location: str,
        config_path: str,
        auto_reconnect: bool = False,
        kill_switch: bool = False,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO vpn_profiles
                (name, protocol, location, config_path, auto_reconnect, kill_switch, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    protocol=excluded.protocol,
                    location=excluded.location,
                    config_path=excluded.config_path,
                    auto_reconnect=excluded.auto_reconnect,
                    kill_switch=excluded.kill_switch
                """,
                (
                    name,
                    protocol.lower(),
                    location,
                    config_path,
                    1 if auto_reconnect else 0,
                    1 if kill_switch else 0,
                    time.time(),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_vpn_profiles(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM vpn_profiles ORDER BY name ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_vpn_profile(self, profile_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM vpn_profiles WHERE id = ?", (profile_id,))
            self._conn.commit()

    def clear_vpn_profiles(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM vpn_profiles")
            self._conn.commit()
