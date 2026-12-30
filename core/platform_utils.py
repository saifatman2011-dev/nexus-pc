"""Cross-platform OS helpers, privilege detection, and formatting utilities."""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from core.config import (
    IS_WINDOWS,
    PROTECTED_SYSTEM_PATHS_LINUX,
    PROTECTED_SYSTEM_PATHS_WIN,
)


def is_admin() -> bool:
    """Return True if running with Administrator (Windows) or root (POSIX) privileges."""
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def request_uac_elevation() -> tuple[bool, str]:
    """On Windows, relaunch the current executable/script with UAC elevation prompt."""
    if not IS_WINDOWS:
        return False, "Administrator UAC elevation is only supported on Windows."
    try:
        exe = sys.executable
        params = " ".join(f'"{arg}"' for arg in sys.argv)
        res = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        if res > 32:
            return True, "Elevated instance launched."
        return False, f"UAC elevation cancelled or failed (code {res})."
    except Exception as exc:
        return False, str(exc)


def get_os_summary() -> dict[str, str]:
    """Return human-readable OS and hardware architecture metadata."""
    return {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "node": platform.node(),
        "python": platform.python_version(),
        "privileges": "Administrator" if is_admin() else "Standard User",
    }


def is_protected_system_path(path: Path | str) -> bool:
    """Return True if the path sits inside a critical OS or security directory."""
    try:
        resolved = str(Path(path).resolve())
    except OSError:
        resolved = str(path)
    norm = resolved.replace("/", "\\").lower() if IS_WINDOWS else resolved.lower()
    protected = PROTECTED_SYSTEM_PATHS_WIN if IS_WINDOWS else PROTECTED_SYSTEM_PATHS_LINUX
    for prefix in protected:
        p = prefix.lower()
        if norm == p or norm.startswith(p + ("\\" if IS_WINDOWS else "/")):
            return True
    return False


def format_bytes(num_bytes: float) -> str:
    """Format a byte count into a human-readable string (e.g., '2.4 GB')."""
    if num_bytes < 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    val = float(num_bytes)
    for unit in units:
        if abs(val) < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} PB"


def format_duration(seconds: float) -> str:
    """Format elapsed seconds as HH:MM:SS."""
    total = max(0, int(seconds))
    hrs, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    return f"{hrs:02d}:{mins:02d}:{secs:02d}"


def format_speed_bps(bytes_per_sec: float) -> str:
    """Format network transfer speed."""
    if bytes_per_sec < 1024:
        return f"{bytes_per_sec:.0f} B/s"
    if bytes_per_sec < 1024 * 1024:
        return f"{bytes_per_sec / 1024:.1f} KB/s"
    return f"{bytes_per_sec / (1024 * 1024):.2f} MB/s"


def find_executable(candidates: list[str]) -> str | None:
    """Locate the first existing executable from PATH or absolute paths."""
    for item in candidates:
        if not item:
            continue
        p = Path(item)
        if p.is_absolute() and p.is_file():
            return str(p)
        found = shutil.which(item)
        if found:
            return found
    return None


def run_powershell_json(command: str, timeout: int = 20) -> tuple[bool, str]:
    """Run a read-only PowerShell command on Windows without flashing a console window."""
    if not IS_WINDOWS:
        return False, "PowerShell is only invoked on Windows."
    ps_exe = find_executable(["powershell.exe", "pwsh.exe"])
    if not ps_exe:
        return False, "PowerShell executable not found."
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=creation_flags,
        )
        if proc.returncode == 0:
            return True, proc.stdout.strip()
        return False, (proc.stderr or proc.stdout).strip()
    except subprocess.TimeoutExpired:
        return False, f"PowerShell command timed out after {timeout}s."
    except OSError as exc:
        return False, str(exc)
