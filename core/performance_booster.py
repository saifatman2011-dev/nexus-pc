"""Quick Boost analyzer and user-confirmed safe optimization executor."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.database import Database
from core.junk_cleaner import JunkCleaner, JunkItem
from core.logger import get_logger
from core.platform_utils import format_bytes
from core.process_manager import ProcessEntry, ProcessManager
from core.startup_manager import StartupEntry, StartupManager
from core.system_monitor import SystemMonitor

log = get_logger("performance_booster")


@dataclass
class OptimizationAction:
    action_id: str
    category: str      # "junk", "process", "startup"
    title: str
    description: str
    impact: str        # e.g., "Free ~140 MB disk", "Free ~420 MB RAM"
    risk_level: str    # "low", "medium"
    default_checked: bool
    payload: Any = None


@dataclass
class BoostPlan:
    ram_before_pct: float
    cpu_before_pct: float
    disk_before_pct: float
    actions: list[OptimizationAction] = field(default_factory=list)


@dataclass
class BoostResult:
    ram_before_pct: float
    ram_after_pct: float
    cpu_before_pct: float
    cpu_after_pct: float
    executed_count: int
    failed_count: int
    freed_disk_bytes: int
    messages: list[str] = field(default_factory=list)


class PerformanceBooster:
    """Implements the safe Analyze -> Propose -> Confirm -> Execute -> Results workflow."""

    def __init__(
        self,
        db: Database | None = None,
        monitor: SystemMonitor | None = None,
        process_mgr: ProcessManager | None = None,
        startup_mgr: StartupManager | None = None,
        junk_cleaner: JunkCleaner | None = None,
    ) -> None:
        self.db = db
        self.monitor = monitor or SystemMonitor()
        self.process_mgr = process_mgr or ProcessManager(db=db)
        self.startup_mgr = startup_mgr or StartupManager(db=db)
        self.junk_cleaner = junk_cleaner or JunkCleaner(db=db)

    def analyze(self) -> BoostPlan:
        """Inspect system state and build a transparent list of safe proposed actions."""
        snap = self.monitor.sample()
        plan = BoostPlan(
            ram_before_pct=snap.ram_percent,
            cpu_before_pct=snap.cpu_percent,
            disk_before_pct=snap.primary_disk_percent,
        )

        # 1. Junk / temp files
        junk_items = self.junk_cleaner.scan(max_files_per_category=300)
        if junk_items:
            total_junk = sum(i.size_bytes for i in junk_items)
            if total_junk > 0:
                plan.actions.append(
                    OptimizationAction(
                        action_id="clean_junk",
                        category="junk",
                        title=f"Clean {len(junk_items)} temporary/cache file(s)",
                        description="Removes safe user temp and cache files; system directories and locked files are skipped.",
                        impact=f"Reclaim up to {format_bytes(total_junk)} disk",
                        risk_level="low",
                        default_checked=True,
                        payload=junk_items,
                    )
                )

        # 2. High-risk or unnecessary startup apps (opt-in checked only if high risk)
        for entry in self.startup_mgr.list_entries():
            if not entry.enabled or not entry.writable:
                continue
            if entry.risk_level in ("high", "medium"):
                plan.actions.append(
                    OptimizationAction(
                        action_id=f"startup_{entry.entry_id}",
                        category="startup",
                        title=f"Disable startup item: {entry.name}",
                        description=f"{entry.risk_reason} (reversible via Startup Manager backup).",
                        impact="Faster boot & less background load",
                        risk_level="low",
                        default_checked=(entry.risk_level == "high"),
                        payload=entry,
                    )
                )

        # 3. Resource-heavy non-essential apps (unchecked by default so user never loses work!)
        heavy = self.process_mgr.get_heavy_processes(min_cpu=20.0, min_ram_mb=400.0, include_protected=False)
        for proc in heavy[:5]:
            plan.actions.append(
                OptimizationAction(
                    action_id=f"proc_{proc.pid}",
                    category="process",
                    title=f"Close high-resource app: {proc.name} (PID {proc.pid})",
                    description=f"{proc.description}. Save any open work before closing.",
                    impact=f"Free ~{format_bytes(proc.memory_bytes)} RAM (CPU {proc.cpu_percent:.0f}%)",
                    risk_level="medium",
                    default_checked=False,
                    payload=proc,
                )
            )

        return plan

    def execute(self, plan: BoostPlan, selected_ids: set[str]) -> BoostResult:
        """Execute ONLY the optimization actions explicitly approved by the user."""
        executed = 0
        failed = 0
        freed_bytes = 0
        messages: list[str] = []

        for action in plan.actions:
            if action.action_id not in selected_ids:
                continue
            if action.category == "junk":
                items: list[JunkItem] = action.payload
                res = self.junk_cleaner.clean_items(items)
                executed += 1
                freed_bytes += int(res["removed_bytes"])
                messages.append(str(res["summary"]))
            elif action.category == "startup":
                entry: StartupEntry = action.payload
                ok, msg = self.startup_mgr.set_enabled(entry, False)
                if ok:
                    executed += 1
                else:
                    failed += 1
                messages.append(msg)
            elif action.category == "process":
                proc: ProcessEntry = action.payload
                ok, msg = self.process_mgr.terminate_process(proc.pid, expected_name=proc.name, force=False)
                if ok:
                    executed += 1
                else:
                    failed += 1
                messages.append(msg)

        after = self.monitor.sample()
        if self.db:
            self.db.log_action(
                "performance_booster",
                "quick_boost",
                f"{executed} action(s)",
                "success" if failed == 0 else "partial",
                f"RAM {plan.ram_before_pct:.1f}%->{after.ram_percent:.1f}%, freed {format_bytes(freed_bytes)}",
            )

        return BoostResult(
            ram_before_pct=plan.ram_before_pct,
            ram_after_pct=after.ram_percent,
            cpu_before_pct=plan.cpu_before_pct,
            cpu_after_pct=after.cpu_percent,
            executed_count=executed,
            failed_count=failed,
            freed_disk_bytes=freed_bytes,
            messages=messages,
        )
