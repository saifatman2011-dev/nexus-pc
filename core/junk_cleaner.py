"""Safe temporary file and cache scanner/cleaner with strict system-path protection."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from core.config import IS_WINDOWS
from core.database import Database
from core.logger import get_logger
from core.platform_utils import format_bytes, is_protected_system_path

log = get_logger("junk_cleaner")


@dataclass
class JunkItem:
    path: str
    category: str
    size_bytes: int
    modified_age_days: float
    safe_note: str


class JunkCleaner:
    """Finds and safely removes temporary/cache files while never touching OS files."""

    def __init__(self, db: Database | None = None, extra_targets: list[tuple[str, Path]] | None = None) -> None:
        self.db = db
        self.extra_targets = extra_targets

    def get_scan_targets(self) -> list[tuple[str, Path, str]]:
        """Return (category, directory_path, safety_note) tuples for safe cleanup."""
        if self.extra_targets is not None:
            return [(cat, p, "User-configured test/custom cache folder") for cat, p in self.extra_targets]

        targets: list[tuple[str, Path, str]] = []
        home = Path.home()

        if IS_WINDOWS:
            local_app = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
            temp_env = Path(os.environ.get("TEMP", tempfile.gettempdir()))
            win_dir = Path(os.environ.get("WINDIR", r"C:\Windows"))

            candidates = [
                ("User Temp Files", temp_env, "Temporary files created by apps; locked in-use files are skipped"),
                ("Windows Temp", win_dir / "Temp", "System temporary folder (requires admin for some files)"),
                ("Windows Error Reports", local_app / "Microsoft" / "Windows" / "WER", "Crash report dumps and diagnostics"),
                ("Thumbnail Cache", local_app / "Microsoft" / "Windows" / "Explorer", "Explorer thumbnail cache (.db files skipped if locked)"),
                ("Chrome Cache", local_app / "Google" / "Chrome" / "User Data" / "Default" / "Cache", "Cached web assets only (bookmarks & passwords untouched)"),
                ("Edge Cache", local_app / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache", "Cached web assets only (bookmarks & passwords untouched)"),
                ("Brave Cache", local_app / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache", "Cached web assets only"),
                ("Delivery Optimization", win_dir / "SoftwareDistribution" / "Download", "Old Windows Update installer cache"),
            ]
        else:
            cache_home = Path(os.environ.get("XDG_CACHE_HOME", home / ".cache"))
            candidates = [
                ("User Cache", cache_home / "thumbnails", "Cached thumbnail images"),
                ("Pip Cache", cache_home / "pip", "Downloaded Python package wheel cache"),
                ("Chrome Cache", cache_home / "google-chrome" / "Default" / "Cache", "Browser HTTP cache only"),
                ("Firefox Cache", cache_home / "mozilla" / "firefox", "Browser temporary cache"),
                ("Temp Files", Path(tempfile.gettempdir()), "System temp files owned by current user"),
            ]

        seen: set[str] = set()
        for cat, path, note in candidates:
            if not path.exists() or not path.is_dir():
                continue
            key = str(path.resolve())
            if key in seen or is_protected_system_path(path):
                continue
            seen.add(key)
            targets.append((cat, path, note))
        return targets

    def scan(self, max_files_per_category: int = 500, min_age_seconds: float = 0.0) -> list[JunkItem]:
        """Perform a read-only dry-run scan of safe junk locations."""
        now = time.time()
        items: list[JunkItem] = []

        for category, root, note in self.get_scan_targets():
            if not root.exists():
                continue
            count = 0
            try:
                for dirpath, _dirnames, filenames in os.walk(root):
                    if is_protected_system_path(dirpath):
                        continue
                    for fname in filenames:
                        if count >= max_files_per_category:
                            break
                        fpath = Path(dirpath) / fname
                        if fpath.is_symlink():
                            continue
                        try:
                            stat = fpath.stat()
                        except (PermissionError, OSError):
                            continue
                        # Never touch NEXUS PC's own lock/db files
                        if "nexus_pc" in str(fpath).lower():
                            continue
                        age_sec = max(0.0, now - stat.st_mtime)
                        if age_sec < min_age_seconds:
                            continue
                        if not IS_WINDOWS and hasattr(os, "getuid") and stat.st_uid != os.getuid():
                            continue
                        if stat.st_size <= 0:
                            continue
                        items.append(
                            JunkItem(
                                path=str(fpath),
                                category=category,
                                size_bytes=int(stat.st_size),
                                modified_age_days=round(age_sec / 86400.0, 1),
                                safe_note=note,
                            )
                        )
                        count += 1
                    if count >= max_files_per_category:
                        break
            except (PermissionError, OSError) as exc:
                log.debug("Skipping %s: %s", root, exc)

        items.sort(key=lambda i: i.size_bytes, reverse=True)
        return items

    def summarize_by_category(self, items: list[JunkItem]) -> dict[str, dict[str, int]]:
        summary: dict[str, dict[str, int]] = {}
        for item in items:
            bucket = summary.setdefault(item.category, {"count": 0, "bytes": 0})
            bucket["count"] += 1
            bucket["bytes"] += item.size_bytes
        return summary

    def clean_items(self, items: list[JunkItem]) -> dict[str, object]:
        """Safely delete selected junk files, skipping locked or protected paths."""
        removed_count = 0
        removed_bytes = 0
        skipped_count = 0
        errors: list[str] = []

        for item in items:
            path = Path(item.path)
            if is_protected_system_path(path):
                skipped_count += 1
                errors.append(f"Blocked protected path: {path}")
                continue
            if not path.exists() or path.is_symlink():
                skipped_count += 1
                continue
            try:
                if path.is_file():
                    size = path.stat().st_size
                    path.unlink()
                    removed_count += 1
                    removed_bytes += int(size)
                elif path.is_dir():
                    shutil.rmtree(path)
                    removed_count += 1
                    removed_bytes += item.size_bytes
            except (PermissionError, OSError) as exc:
                skipped_count += 1
                errors.append(f"Skipped (in use/denied): {path.name} ({exc})")

        summary = (
            f"Removed {removed_count} file(s), freed {format_bytes(removed_bytes)}. "
            f"Skipped {skipped_count} locked or protected item(s)."
        )
        log.info(summary)
        if self.db:
            self.db.log_action(
                "junk_cleaner",
                "clean",
                f"{removed_count} items",
                "success" if removed_count or not errors else "partial",
                summary,
            )
        return {
            "removed_count": removed_count,
            "removed_bytes": removed_bytes,
            "skipped_count": skipped_count,
            "errors": errors[:20],
            "summary": summary,
        }
