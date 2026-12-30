"""Startup entry discovery, security heuristics, and reversible enable/disable management."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.config import IS_LINUX, IS_WINDOWS, PUA_KEYWORDS
from core.database import Database
from core.logger import get_logger
from core.platform_utils import is_admin

log = get_logger("startup_manager")

_DISABLED_REG_SUFFIX = r"Software\NexusPC\DisabledStartup"


@dataclass
class StartupEntry:
    entry_id: str
    name: str
    command: str
    source: str       # "HKCU Run", "HKLM Run", "Startup Folder", "XDG Autostart"
    location: str     # Registry key path or file path
    enabled: bool
    risk_level: str   # "low", "medium", "high"
    risk_reason: str
    publisher_hint: str
    writable: bool = True
    metadata: dict[str, Any] | None = None


def _make_id(source: str, location: str, name: str) -> str:
    return hashlib.sha1(f"{source}|{location}|{name}".encode("utf-8", errors="replace")).hexdigest()[:16]


def assess_startup_risk(name: str, command: str) -> tuple[str, str, str]:
    """Assess suspiciousness of a startup entry based on path and keywords."""
    low_name = name.lower()
    low_cmd = command.lower()

    if any(kw in low_name or kw in low_cmd for kw in PUA_KEYWORDS):
        return "high", "Matches potentially unwanted application (PUA) keyword", "Unverified"

    suspicious_paths = ("\\temp\\", "\\tmp\\", "/tmp/", "\\appdata\\local\\temp", "powershell", "-enc ", "-encodedcommand", "wscript", "mshta", "rundll32", "curl ", "wget ")
    if any(tok in low_cmd for tok in suspicious_paths):
        return "high", "Executes from temp folder or invokes script/download host at startup", "Unverified"

    if "\\downloads\\" in low_cmd or "/downloads/" in low_cmd:
        return "medium", "Runs directly from Downloads folder — confirm you trust it", "Unknown"

    for known, label in (
        ("microsoft", "Microsoft"),
        ("windows", "Microsoft"),
        ("google", "Google"),
        ("chrome", "Google"),
        ("discord", "Discord"),
        ("steam", "Valve"),
        ("spotify", "Spotify"),
        ("nvidia", "NVIDIA"),
        ("intel", "Intel"),
        ("amd", "AMD"),
        ("realtek", "Realtek"),
        ("logitech", "Logitech"),
        ("dropbox", "Dropbox"),
        ("onedrive", "Microsoft"),
        ("slack", "Slack"),
    ):
        if known in low_cmd or known in low_name:
            return "low", "Recognized common software publisher pattern", label

    return "low", "Standard user startup entry", "Unknown"


class StartupManager:
    """Manages Windows Registry/Folder startup items (or XDG autostart on Linux) with SQLite backup & undo."""

    def __init__(self, db: Database | None = None, custom_autostart_dir: Path | None = None) -> None:
        self.db = db
        self.custom_autostart_dir = custom_autostart_dir

    def list_entries(self) -> list[StartupEntry]:
        """Enumerate active and Nexus-disabled startup entries."""
        entries: list[StartupEntry] = []
        if IS_WINDOWS and self.custom_autostart_dir is None:
            entries.extend(self._list_windows_registry())
            entries.extend(self._list_windows_startup_folders())
        else:
            entries.extend(self._list_xdg_autostart())
        entries.sort(key=lambda e: (not e.enabled, e.risk_level != "high", e.name.lower()))
        return entries

    def detect_new_entries(self) -> list[StartupEntry]:
        """Compare live startup entries with baseline stored in SQLite; record new ones."""
        current = self.list_entries()
        if not self.db:
            return []
        known = self.db.get_known_startup_ids()
        if not known:
            # First run establishes baseline without false-positive alerts
            self.db.record_startup_baseline([(e.entry_id, e.name) for e in current])
            return []
        new_items = [e for e in current if e.entry_id not in known]
        if new_items:
            self.db.record_startup_baseline([(e.entry_id, e.name) for e in new_items])
        return new_items

    def _list_windows_registry(self) -> list[StartupEntry]:
        entries: list[StartupEntry] = []
        try:
            import winreg  # type: ignore[import-not-found]
        except ImportError:
            return entries

        targets = [
            ("HKCU Run", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", True, True),
            ("HKCU RunOnce", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", True, True),
            ("HKLM Run", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", True, is_admin()),
            ("HKCU (Disabled)", winreg.HKEY_CURRENT_USER, _DISABLED_REG_SUFFIX, False, True),
        ]
        for source, hive, subkey, enabled, writable in targets:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                    idx = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, idx)
                            idx += 1
                        except OSError:
                            break
                        cmd = str(value)
                        risk, reason, pub = assess_startup_risk(name, cmd)
                        entries.append(
                            StartupEntry(
                                entry_id=_make_id(source, subkey, name),
                                name=name,
                                command=cmd,
                                source=source,
                                location=f"{'HKCU' if hive == winreg.HKEY_CURRENT_USER else 'HKLM'}\\{subkey}",
                                enabled=enabled,
                                risk_level=risk,
                                risk_reason=reason,
                                publisher_hint=pub,
                                writable=writable,
                                metadata={"hive": "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM", "subkey": subkey},
                            )
                        )
            except OSError:
                continue
        return entries

    def _list_windows_startup_folders(self) -> list[StartupEntry]:
        entries: list[StartupEntry] = []
        folders = [
            ("Startup Folder", Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup", True),
            ("All Users Startup", Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup", is_admin()),
        ]
        for source, folder, writable in folders:
            if not folder.exists():
                continue
            for item in folder.iterdir():
                if not item.is_file():
                    continue
                if item.name.lower() == "desktop.ini":
                    continue
                is_disabled = item.name.endswith(".nexus_disabled")
                display_name = item.name[:-15] if is_disabled else item.name
                risk, reason, pub = assess_startup_risk(display_name, str(item))
                entries.append(
                    StartupEntry(
                        entry_id=_make_id(source, str(folder), display_name),
                        name=display_name,
                        command=str(item),
                        source=source,
                        location=str(folder),
                        enabled=not is_disabled,
                        risk_level=risk,
                        risk_reason=reason,
                        publisher_hint=pub,
                        writable=writable,
                        metadata={"file_path": str(item)},
                    )
                )
        return entries

    def _list_xdg_autostart(self) -> list[StartupEntry]:
        entries: list[StartupEntry] = []
        folder = self.custom_autostart_dir or (Path.home() / ".config" / "autostart")
        if not folder.exists():
            return entries
        for item in sorted(folder.glob("*.desktop")):
            try:
                text = item.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            name = item.stem
            exec_cmd = ""
            hidden = False
            for line in text.splitlines():
                if line.startswith("Name=") and name == item.stem:
                    name = line.split("=", 1)[1].strip()
                elif line.startswith("Exec="):
                    exec_cmd = line.split("=", 1)[1].strip()
                elif line.strip().lower() in ("hidden=true", "x-gnome-autostart-enabled=false"):
                    hidden = True
            risk, reason, pub = assess_startup_risk(name, exec_cmd)
            entries.append(
                StartupEntry(
                    entry_id=_make_id("XDG Autostart", str(folder), item.name),
                    name=name,
                    command=exec_cmd or str(item),
                    source="XDG Autostart",
                    location=str(item),
                    enabled=not hidden,
                    risk_level=risk,
                    risk_reason=reason,
                    publisher_hint=pub,
                    writable=os.access(item, os.W_OK),
                    metadata={"file_path": str(item)},
                )
            )
        return entries

    def set_enabled(self, entry: StartupEntry, enable: bool) -> tuple[bool, str]:
        """Safely enable or disable a startup entry and store a reversible backup in SQLite."""
        if not entry.writable:
            return False, f"Administrator rights required to modify '{entry.name}' ({entry.source})."

        if self.db:
            self.db.add_startup_backup(
                entry_id=entry.entry_id,
                name=entry.name,
                source=entry.source,
                location=entry.location,
                command=entry.command,
                original_enabled=entry.enabled,
                metadata=entry.metadata,
            )

        if IS_WINDOWS and self.custom_autostart_dir is None:
            ok, msg = self._set_windows_enabled(entry, enable)
        else:
            ok, msg = self._set_xdg_enabled(entry, enable)

        if self.db:
            self.db.log_action(
                "startup_manager",
                "enable" if enable else "disable",
                entry.name,
                "success" if ok else "failed",
                msg,
                undo_data={
                    "entry_id": entry.entry_id,
                    "name": entry.name,
                    "restore_enabled": entry.enabled,
                    "source": entry.source,
                    "location": entry.location,
                    "command": entry.command,
                },
            )
        return ok, msg

    def _set_windows_enabled(self, entry: StartupEntry, enable: bool) -> tuple[bool, str]:
        meta = entry.metadata or {}
        if "file_path" in meta:
            src = Path(meta["file_path"])
            if not src.exists():
                return False, f"Startup file not found: {src}"
            try:
                if enable and src.name.endswith(".nexus_disabled"):
                    dst = src.with_name(src.name[:-15])
                    shutil.move(str(src), str(dst))
                    return True, f"Re-enabled startup item '{entry.name}'."
                if not enable and not src.name.endswith(".nexus_disabled"):
                    dst = src.with_name(src.name + ".nexus_disabled")
                    shutil.move(str(src), str(dst))
                    return True, f"Disabled startup item '{entry.name}' (recoverable)."
                return True, f"'{entry.name}' is already {'enabled' if enable else 'disabled'}."
            except OSError as exc:
                return False, f"Could not update startup file: {exc}"

        try:
            import winreg  # type: ignore[import-not-found]
        except ImportError:
            return False, "winreg module unavailable."

        hive = winreg.HKEY_CURRENT_USER if meta.get("hive", "HKCU") == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        run_subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
        try:
            if not enable:
                # Save into NexusPC disabled backup key, then delete from Run
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _DISABLED_REG_SUFFIX) as bak:
                    winreg.SetValueEx(bak, entry.name, 0, winreg.REG_SZ, entry.command)
                with winreg.OpenKey(hive, meta.get("subkey", run_subkey), 0, winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, entry.name)
                return True, f"Disabled '{entry.name}' (backed up for one-click restore)."
            else:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_subkey, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, entry.name, 0, winreg.REG_SZ, entry.command)
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _DISABLED_REG_SUFFIX, 0, winreg.KEY_SET_VALUE) as bak:
                        winreg.DeleteValue(bak, entry.name)
                except OSError:
                    pass
                return True, f"Restored '{entry.name}' to startup."
        except PermissionError:
            return False, f"Permission denied modifying registry entry '{entry.name}'. Run as Administrator."
        except OSError as exc:
            return False, f"Registry update failed for '{entry.name}': {exc}"

    def _set_xdg_enabled(self, entry: StartupEntry, enable: bool) -> tuple[bool, str]:
        meta = entry.metadata or {}
        path = Path(meta.get("file_path", entry.location))
        if not path.exists():
            return False, f"Desktop entry not found: {path}"
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            filtered = [
                ln for ln in lines
                if not ln.strip().lower().startswith(("hidden=", "x-gnome-autostart-enabled="))
            ]
            if not any(ln.strip() == "[Desktop Entry]" for ln in filtered):
                filtered.insert(0, "[Desktop Entry]")
            if not enable:
                filtered.append("Hidden=true")
                filtered.append("X-GNOME-Autostart-enabled=false")
            else:
                filtered.append("Hidden=false")
                filtered.append("X-GNOME-Autostart-enabled=true")
            path.write_text("\n".join(filtered) + "\n", encoding="utf-8")
            return True, f"{'Enabled' if enable else 'Disabled'} startup item '{entry.name}'."
        except OSError as exc:
            return False, f"Failed to update '{path}': {exc}"

    def restore_latest_backup(self) -> tuple[bool, str]:
        """Restore the most recently modified startup entry from SQLite backup."""
        if not self.db:
            return False, "No backup database configured."
        backups = self.db.get_startup_backups(limit=1)
        if not backups:
            return False, "No startup backup history available to restore."
        rec = backups[0]
        meta = json.loads(rec.get("metadata_json") or "{}")
        entry = StartupEntry(
            entry_id=rec["entry_id"],
            name=rec["name"],
            command=rec["command"],
            source=rec["source"],
            location=rec["location"],
            enabled=not bool(rec["original_enabled"]),
            risk_level="low",
            risk_reason="Restored from backup",
            publisher_hint="",
            writable=True,
            metadata=meta,
        )
        return self.set_enabled(entry, bool(rec["original_enabled"]))
