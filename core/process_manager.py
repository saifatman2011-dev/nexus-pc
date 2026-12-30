"""Process inspection, safety classification, and protected termination engine."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import psutil

from core.config import (
    CRITICAL_LINUX_PROCESSES,
    CRITICAL_WINDOWS_PROCESSES,
    KNOWN_APP_DESCRIPTIONS,
    PROTECTED_PROCESSES,
    PUA_KEYWORDS,
    SECURITY_PROTECTED_PROCESSES,
)
from core.database import Database
from core.logger import get_logger
from core.platform_utils import format_bytes, is_protected_system_path

log = get_logger("process_manager")


@dataclass
class ProcessEntry:
    pid: int
    name: str
    cpu_percent: float
    memory_bytes: int
    memory_percent: float
    status: str
    username: str
    exe_path: str
    cmdline: str
    classification: str  # "essential", "trusted", "unknown", "pua"
    description: str
    protected: bool
    is_current_app: bool = False


def classify_process(name: str, exe_path: str = "", pid: int = -1) -> tuple[str, str, bool]:
    """Classify a process into essential / trusted / unknown / pua with explanation.

    Returns (classification, description, is_protected).
    """
    low = (name or "").strip().lower()
    low_exe = (exe_path or "").strip().lower()

    if pid in (0, 4):
        return "essential", "Operating system kernel / idle task (never terminate)", True

    if low in SECURITY_PROTECTED_PROCESSES:
        desc = KNOWN_APP_DESCRIPTIONS.get(low, ("", "Security / antivirus protection process"))[1]
        return "essential", f"{desc} — protected security process", True

    if low in CRITICAL_WINDOWS_PROCESSES or low in CRITICAL_LINUX_PROCESSES:
        desc = KNOWN_APP_DESCRIPTIONS.get(low, ("", "Essential operating system component"))[1]
        return "essential", f"{desc} — required by the OS", True

    if any(kw in low or kw in low_exe for kw in PUA_KEYWORDS):
        return "pua", "Matches potentially unwanted application (PUA) naming pattern — inspect before closing", False

    if low in KNOWN_APP_DESCRIPTIONS:
        cat, desc = KNOWN_APP_DESCRIPTIONS[low]
        is_prot = cat == "essential" or low in PROTECTED_PROCESSES
        return cat, desc, is_prot

    if low_exe and is_protected_system_path(exe_path):
        return "essential", "Executable located in a protected system directory", True

    # Common user-facing app heuristics
    if low_exe:
        if "program files" in low_exe:
            return "trusted", f"Installed desktop application ({exe_path})", False
        if "appdata\\local\\temp" in low_exe or "/tmp/" in low_exe:
            return "unknown", "Running from a temporary directory — verify origin carefully", False

    return "unknown", "Unrecognized application — verify publisher and purpose before closing", False


class ProcessManager:
    """Safely lists, analyzes, and terminates non-essential user applications."""

    def __init__(self, db: Database | None = None) -> None:
        self.db = db
        self._own_pid = os.getpid()

    def list_processes(self, limit: int = 300, sort_by: str = "memory") -> list[ProcessEntry]:
        """Return currently running processes with live CPU/RAM metrics and safety labels."""
        entries: list[ProcessEntry] = []
        attrs = ["pid", "name", "cpu_percent", "memory_info", "memory_percent", "status", "username", "exe", "cmdline"]
        for proc in psutil.process_iter(attrs=attrs):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                name = str(info.get("name") or "")
                if not name:
                    continue
                exe_path = str(info.get("exe") or "")
                mem_info = info.get("memory_info")
                mem_bytes = int(mem_info.rss) if mem_info else 0
                mem_pct = round(float(info.get("memory_percent") or 0.0), 1)
                cpu_pct = round(float(info.get("cpu_percent") or 0.0), 1)
                cmdline_list = info.get("cmdline") or []
                cmdline = " ".join(str(x) for x in cmdline_list)[:240]
                username = str(info.get("username") or "")
                status = str(info.get("status") or "")

                classification, description, protected = classify_process(name, exe_path, pid)
                is_self = pid == self._own_pid
                if is_self:
                    protected = True
                    description = "NEXUS PC (this running application)"

                entries.append(
                    ProcessEntry(
                        pid=pid,
                        name=name,
                        cpu_percent=cpu_pct,
                        memory_bytes=mem_bytes,
                        memory_percent=mem_pct,
                        status=status,
                        username=username,
                        exe_path=exe_path,
                        cmdline=cmdline,
                        classification=classification,
                        description=description,
                        protected=protected,
                        is_current_app=is_self,
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as exc:
                log.debug("Skipping process due to error: %s", exc)

        if sort_by == "cpu":
            entries.sort(key=lambda e: (e.cpu_percent, e.memory_bytes), reverse=True)
        elif sort_by == "name":
            entries.sort(key=lambda e: e.name.lower())
        else:
            entries.sort(key=lambda e: (e.memory_bytes, e.cpu_percent), reverse=True)

        return entries[:limit]

    def get_heavy_processes(
        self,
        min_cpu: float = 15.0,
        min_ram_mb: float = 250.0,
        include_protected: bool = False,
    ) -> list[ProcessEntry]:
        """Return resource-heavy processes suitable for inspection or safe closing."""
        min_ram_bytes = int(min_ram_mb * 1024 * 1024)
        heavy: list[ProcessEntry] = []
        for proc in self.list_processes(limit=400, sort_by="memory"):
            if proc.is_current_app:
                continue
            if not include_protected and proc.protected:
                continue
            if proc.cpu_percent >= min_cpu or proc.memory_bytes >= min_ram_bytes:
                heavy.append(proc)
        return heavy

    def terminate_process(self, pid: int, expected_name: str = "", force: bool = False) -> tuple[bool, str]:
        """Safely terminate a non-essential process after enforcing all protection checks."""
        if pid <= 0 or pid == self._own_pid:
            return False, "Refusing to terminate NEXUS PC or an invalid/kernel PID."

        try:
            proc = psutil.Process(pid)
            name = proc.name()
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied, OSError):
                exe_path = ""
        except psutil.NoSuchProcess:
            return False, f"Process PID {pid} no longer exists."
        except psutil.AccessDenied:
            return False, f"Access denied inspecting PID {pid}."

        if expected_name and name.lower() != expected_name.lower():
            return False, f"Safety check aborted: PID {pid} is now '{name}', not '{expected_name}'."

        classification, description, protected = classify_process(name, exe_path, pid)
        if protected:
            msg = f"Blocked: '{name}' (PID {pid}) is protected ({description})."
            log.warning(msg)
            if self.db:
                self.db.log_action("process_manager", "terminate_blocked", f"{name} ({pid})", "blocked", description)
            return False, msg

        try:
            mem_before = proc.memory_info().rss
        except Exception:
            mem_before = 0

        try:
            if force:
                proc.kill()
            else:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except psutil.TimeoutExpired:
                    return False, (
                        f"'{name}' (PID {pid}) did not close gracefully within 4 seconds. "
                        "You can retry with Force Close if it is unresponsive."
                    )
            msg = f"Closed '{name}' (PID {pid}), releasing ~{format_bytes(mem_before)} RAM."
            log.info(msg)
            if self.db:
                self.db.log_action(
                    "process_manager",
                    "force_terminate" if force else "terminate",
                    f"{name} ({pid})",
                    "success",
                    f"Freed ~{format_bytes(mem_before)}; classification={classification}",
                )
            return True, msg
        except psutil.NoSuchProcess:
            return True, f"'{name}' (PID {pid}) exited."
        except psutil.AccessDenied:
            msg = f"Administrator permission required to close '{name}' (PID {pid})."
            if self.db:
                self.db.log_action("process_manager", "terminate", f"{name} ({pid})", "denied", msg)
            return False, msg
        except Exception as exc:
            return False, f"Failed to close '{name}': {exc}"

    def describe_process_detail(self, pid: int) -> dict[str, Any]:
        """Return rich details for displaying a confirmation dialog before closing."""
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            try:
                exe = proc.exe()
            except (psutil.AccessDenied, OSError):
                exe = "Unavailable"
            try:
                cmdline = " ".join(proc.cmdline())[:500]
            except (psutil.AccessDenied, OSError):
                cmdline = "Unavailable"
            mem = proc.memory_info().rss
            cls, desc, prot = classify_process(name, exe if exe != "Unavailable" else "", pid)
            return {
                "pid": pid,
                "name": name,
                "exe_path": exe,
                "cmdline": cmdline,
                "memory_bytes": mem,
                "cpu_percent": proc.cpu_percent(interval=None),
                "classification": cls,
                "description": desc,
                "protected": prot or pid == self._own_pid,
            }
        except psutil.NoSuchProcess:
            return {"pid": pid, "name": "Exited", "error": "Process is no longer running."}
        except Exception as exc:
            return {"pid": pid, "name": "Unknown", "error": str(exc)}
