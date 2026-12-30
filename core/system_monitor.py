"""Real-time hardware and OS telemetry powered by psutil and optional hardware sensors."""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from core.config import IS_LINUX, IS_WINDOWS
from core.logger import get_logger
from core.platform_utils import run_powershell_json

log = get_logger("system_monitor")


@dataclass
class DiskInfo:
    device: str
    mountpoint: str
    fstype: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    percent: float


@dataclass
class SystemSnapshot:
    timestamp: float
    cpu_percent: float
    cpu_per_core: list[float]
    cpu_freq_mhz: float | None
    cpu_count_logical: int
    cpu_count_physical: int
    cpu_temp_c: float | None
    cpu_temp_source: str
    ram_total_bytes: int
    ram_used_bytes: int
    ram_available_bytes: int
    ram_percent: float
    swap_total_bytes: int
    swap_used_bytes: int
    swap_percent: float
    disks: list[DiskInfo]
    primary_disk_percent: float
    primary_disk_free_bytes: int
    primary_disk_total_bytes: int
    net_sent_bps: float
    net_recv_bps: float
    net_total_sent: int
    net_total_recv: int
    gpu_percent: float | None
    gpu_name: str
    gpu_memory_percent: float | None
    gpu_temp_c: float | None
    battery_percent: float | None
    battery_plugged: bool | None
    battery_health_percent: float | None
    running_processes: int
    uptime_seconds: float
    health_score: int = 100
    health_label: str = "Healthy"
    health_breakdown: list[dict[str, Any]] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


class SystemMonitor:
    """Collects live, real-world telemetry without fake or simulated values."""

    def __init__(self) -> None:
        self._last_net = psutil.net_io_counters()
        self._last_net_time = time.monotonic()
        # Prime cpu_percent so subsequent non-blocking calls return accurate readings
        psutil.cpu_percent(interval=None)
        psutil.cpu_percent(interval=None, percpu=True)
        self._cached_gpu: tuple[float, dict[str, Any]] = (0.0, {})
        self._cached_temp: tuple[float, tuple[float | None, str]] = (0.0, (None, "Unavailable"))
        self._cached_batt_health: tuple[float, float | None] = (0.0, None)
        self._nvidia_smi_path = shutil.which("nvidia-smi")

    def sample(
        self,
        startup_count: int = 0,
        suspicious_count: int = 0,
        security_healthy: bool | None = None,
        junk_bytes: int = 0,
    ) -> SystemSnapshot:
        """Capture a live snapshot of system performance and compute PC health score."""
        now = time.time()
        cpu_pct = float(psutil.cpu_percent(interval=None))
        cpu_cores = [float(x) for x in psutil.cpu_percent(interval=None, percpu=True)]
        freq = psutil.cpu_freq()
        cpu_freq_mhz = round(freq.current, 0) if freq and freq.current else None

        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()

        disks = self._collect_disks()
        primary = disks[0] if disks else DiskInfo("", "", "", 0, 0, 0, 0.0)
        if IS_WINDOWS:
            for d in disks:
                if d.mountpoint.upper().startswith("C:"):
                    primary = d
                    break
        else:
            for d in disks:
                if d.mountpoint == "/":
                    primary = d
                    break

        net_now = psutil.net_io_counters()
        mono = time.monotonic()
        dt = max(0.05, mono - self._last_net_time)
        sent_bps = max(0.0, (net_now.bytes_sent - self._last_net.bytes_sent) / dt)
        recv_bps = max(0.0, (net_now.bytes_recv - self._last_net.bytes_recv) / dt)
        self._last_net = net_now
        self._last_net_time = mono

        cpu_temp, temp_source = self._get_cpu_temperature()
        gpu_info = self._get_gpu_info()
        batt_pct, batt_plugged, batt_health = self._get_battery_info()

        try:
            proc_count = len(psutil.pids())
        except Exception:
            proc_count = 0

        try:
            uptime = max(0.0, now - psutil.boot_time())
        except Exception:
            uptime = 0.0

        snap = SystemSnapshot(
            timestamp=now,
            cpu_percent=round(cpu_pct, 1),
            cpu_per_core=cpu_cores,
            cpu_freq_mhz=cpu_freq_mhz,
            cpu_count_logical=psutil.cpu_count(logical=True) or 1,
            cpu_count_physical=psutil.cpu_count(logical=False) or 1,
            cpu_temp_c=cpu_temp,
            cpu_temp_source=temp_source,
            ram_total_bytes=int(vm.total),
            ram_used_bytes=int(vm.used),
            ram_available_bytes=int(vm.available),
            ram_percent=round(float(vm.percent), 1),
            swap_total_bytes=int(sw.total),
            swap_used_bytes=int(sw.used),
            swap_percent=round(float(sw.percent), 1),
            disks=disks,
            primary_disk_percent=round(primary.percent, 1),
            primary_disk_free_bytes=primary.free_bytes,
            primary_disk_total_bytes=primary.total_bytes,
            net_sent_bps=sent_bps,
            net_recv_bps=recv_bps,
            net_total_sent=int(net_now.bytes_sent),
            net_total_recv=int(net_now.bytes_recv),
            gpu_percent=gpu_info.get("util"),
            gpu_name=str(gpu_info.get("name", "")),
            gpu_memory_percent=gpu_info.get("mem_pct"),
            gpu_temp_c=gpu_info.get("temp"),
            battery_percent=batt_pct,
            battery_plugged=batt_plugged,
            battery_health_percent=batt_health,
            running_processes=proc_count,
            uptime_seconds=uptime,
        )

        score, label, breakdown, recs = compute_health_score(
            snap,
            startup_count=startup_count,
            suspicious_count=suspicious_count,
            security_healthy=security_healthy,
            junk_bytes=junk_bytes,
        )
        snap.health_score = score
        snap.health_label = label
        snap.health_breakdown = breakdown
        snap.recommendations = recs
        return snap

    def _collect_disks(self) -> list[DiskInfo]:
        results: list[DiskInfo] = []
        seen_mounts: set[str] = set()
        try:
            parts = psutil.disk_partitions(all=False)
        except Exception:
            return results
        for part in parts:
            if part.mountpoint in seen_mounts:
                continue
            if IS_LINUX and part.fstype in ("squashfs", "tmpfs", "devtmpfs", "overlay"):
                continue
            if "cdrom" in part.opts or part.fstype == "":
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError):
                continue
            seen_mounts.add(part.mountpoint)
            results.append(
                DiskInfo(
                    device=part.device,
                    mountpoint=part.mountpoint,
                    fstype=part.fstype,
                    total_bytes=int(usage.total),
                    used_bytes=int(usage.used),
                    free_bytes=int(usage.free),
                    percent=round(float(usage.percent), 1),
                )
            )
        return results

    def _get_cpu_temperature(self) -> tuple[float | None, str]:
        mono = time.monotonic()
        if mono - self._cached_temp[0] < 4.0:
            return self._cached_temp[1]

        result: tuple[float | None, str] = (None, "Not supported by hardware/OS")
        # 1) psutil native sensor reading (Linux / some BSDs)
        if hasattr(psutil, "sensors_temperatures"):
            try:
                temps = psutil.sensors_temperatures() or {}
                preferred = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "acpitz")
                chosen_val: float | None = None
                chosen_src = ""
                for key in preferred:
                    if key in temps and temps[key]:
                        readings = [t.current for t in temps[key] if t.current and 0 < t.current < 130]
                        if readings:
                            chosen_val = round(max(readings), 1)
                            chosen_src = key
                            break
                if chosen_val is None:
                    for key, entries in temps.items():
                        readings = [t.current for t in entries if t.current and 0 < t.current < 130]
                        if readings:
                            chosen_val = round(max(readings), 1)
                            chosen_src = key
                            break
                if chosen_val is not None:
                    result = (chosen_val, f"psutil ({chosen_src})")
            except Exception as exc:
                log.debug("Temperature read error: %s", exc)

        # 2) Windows WMI ACPI ThermalZone fallback (requires hardware/BIOS support)
        if result[0] is None and IS_WINDOWS:
            ok, out = run_powershell_json(
                "Get-CimInstance -Namespace root/WMI -ClassName MSAcpi_ThermalZoneTemperature "
                "-ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty CurrentTemperature",
                timeout=3,
            )
            if ok and out.strip().isdigit():
                kelvin_tenths = int(out.strip())
                celsius = round((kelvin_tenths / 10.0) - 273.15, 1)
                if 5.0 < celsius < 125.0:
                    result = (celsius, "WMI ThermalZone")
                else:
                    result = (None, "Unavailable (no valid WMI reading)")

        self._cached_temp = (mono, result)
        return result

    def _get_gpu_info(self) -> dict[str, Any]:
        mono = time.monotonic()
        if mono - self._cached_gpu[0] < 4.0:
            return self._cached_gpu[1]

        info: dict[str, Any] = {}
        if self._nvidia_smi_path:
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.run(
                    [
                        self._nvidia_smi_path,
                        "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                        "--format=csv,noheader,nounits",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    creationflags=creation_flags,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    parts = [p.strip() for p in proc.stdout.strip().splitlines()[0].split(",")]
                    if len(parts) >= 5:
                        mem_used = float(parts[2])
                        mem_total = max(1.0, float(parts[3]))
                        info = {
                            "name": parts[0],
                            "util": round(float(parts[1]), 1),
                            "mem_pct": round((mem_used / mem_total) * 100.0, 1),
                            "temp": round(float(parts[4]), 1),
                        }
            except Exception as exc:
                log.debug("nvidia-smi query failed: %s", exc)

        self._cached_gpu = (mono, info)
        return info

    def _get_battery_info(self) -> tuple[float | None, bool | None, float | None]:
        batt = psutil.sensors_battery()
        if batt is None:
            return None, None, None
        pct = round(float(batt.percent), 1)
        plugged = bool(batt.power_plugged)

        mono = time.monotonic()
        if mono - self._cached_batt_health[0] < 60.0:
            return pct, plugged, self._cached_batt_health[1]

        health: float | None = None
        if IS_LINUX:
            base = Path("/sys/class/power_supply")
            if base.exists():
                for entry in base.iterdir():
                    if not entry.name.upper().startswith("BAT"):
                        continue
                    try:
                        ef = entry / "energy_full"
                        ed = entry / "energy_full_design"
                        cf = entry / "charge_full"
                        cd = entry / "charge_full_design"
                        if ef.exists() and ed.exists():
                            full = float(ef.read_text().strip())
                            design = float(ed.read_text().strip())
                            if design > 0:
                                health = round(min(100.0, (full / design) * 100.0), 1)
                                break
                        elif cf.exists() and cd.exists():
                            full = float(cf.read_text().strip())
                            design = float(cd.read_text().strip())
                            if design > 0:
                                health = round(min(100.0, (full / design) * 100.0), 1)
                                break
                    except OSError:
                        continue
        elif IS_WINDOWS:
            ok, out = run_powershell_json(
                "$d = (Get-CimInstance -Namespace root/WMI -ClassName BatteryStaticData "
                "-ErrorAction SilentlyContinue | Select-Object -First 1).DesignedCapacity; "
                "$f = (Get-CimInstance -Namespace root/WMI -ClassName BatteryFullChargedCapacity "
                "-ErrorAction SilentlyContinue | Select-Object -First 1).FullChargedCapacity; "
                "if ($d -and $f -and $d -gt 0) { [math]::Round(($f / $d) * 100, 1) }",
                timeout=4,
            )
            if ok and out.strip():
                try:
                    val = float(out.strip())
                    if 1.0 <= val <= 100.0:
                        health = val
                except ValueError:
                    pass

        self._cached_batt_health = (mono, health)
        return pct, plugged, health


def compute_health_score(
    snap: SystemSnapshot,
    startup_count: int = 0,
    suspicious_count: int = 0,
    security_healthy: bool | None = None,
    junk_bytes: int = 0,
) -> tuple[int, str, list[dict[str, Any]], list[str]]:
    """Compute a transparent, measurable PC health score (0–100) and recommendations."""
    score = 100
    breakdown: list[dict[str, Any]] = []
    recs: list[str] = []

    # CPU load penalty
    cpu_pen = 0
    if snap.cpu_percent >= 90:
        cpu_pen = 22
        recs.append(f"CPU load is very high ({snap.cpu_percent:.0f}%). Review resource-heavy apps in Process Manager.")
    elif snap.cpu_percent >= 75:
        cpu_pen = 12
        recs.append(f"CPU load is elevated ({snap.cpu_percent:.0f}%). Consider closing unused background apps.")
    elif snap.cpu_percent >= 55:
        cpu_pen = 5
    breakdown.append({"factor": "CPU Load", "value": f"{snap.cpu_percent:.0f}%", "penalty": cpu_pen})
    score -= cpu_pen

    # RAM pressure penalty
    ram_pen = 0
    if snap.ram_percent >= 90:
        ram_pen = 22
        recs.append(f"Memory usage is critical ({snap.ram_percent:.0f}%). Run Quick Boost or close heavy browser tabs/apps.")
    elif snap.ram_percent >= 80:
        ram_pen = 12
        recs.append(f"Memory usage is high ({snap.ram_percent:.0f}%). Closing background apps will free RAM.")
    elif snap.ram_percent >= 65:
        ram_pen = 4
    breakdown.append({"factor": "Memory Pressure", "value": f"{snap.ram_percent:.0f}%", "penalty": ram_pen})
    score -= ram_pen

    # Primary disk utilization penalty
    disk_pen = 0
    if snap.primary_disk_percent >= 92:
        disk_pen = 20
        recs.append(f"Primary storage is almost full ({snap.primary_disk_percent:.0f}%). Run Junk Cleaner to free space.")
    elif snap.primary_disk_percent >= 82:
        disk_pen = 10
        recs.append(f"Primary storage is getting full ({snap.primary_disk_percent:.0f}%). Review temporary files in Junk Cleaner.")
    breakdown.append({"factor": "Storage Usage", "value": f"{snap.primary_disk_percent:.0f}%", "penalty": disk_pen})
    score -= disk_pen

    # CPU temperature penalty (only if hardware reports it)
    if snap.cpu_temp_c is not None:
        temp_pen = 0
        if snap.cpu_temp_c >= 90:
            temp_pen = 15
            recs.append(f"CPU temperature is high ({snap.cpu_temp_c:.0f}°C). Check cooling fans and airflow.")
        elif snap.cpu_temp_c >= 80:
            temp_pen = 6
        breakdown.append({"factor": "CPU Temperature", "value": f"{snap.cpu_temp_c:.0f}°C", "penalty": temp_pen})
        score -= temp_pen

    # Startup clutter penalty
    startup_pen = 0
    if startup_count >= 15:
        startup_pen = 10
        recs.append(f"{startup_count} startup entries detected. Disable unneeded startup apps to speed up boot.")
    elif startup_count >= 9:
        startup_pen = 5
        recs.append(f"{startup_count} startup entries detected. Review Startup Manager for unnecessary items.")
    breakdown.append({"factor": "Startup Items", "value": str(startup_count), "penalty": startup_pen})
    score -= startup_pen

    # Security findings penalty
    sec_pen = 0
    if suspicious_count > 0:
        sec_pen = min(25, suspicious_count * 10)
        recs.append(f"{suspicious_count} suspicious item(s) flagged. Review them in Smart Security Center.")
    if security_healthy is False:
        sec_pen += 15
        recs.append("Microsoft Defender reports protection attention needed. Open Security Center to inspect.")
    breakdown.append({"factor": "Security Posture", "value": f"{suspicious_count} flagged", "penalty": sec_pen})
    score -= sec_pen

    # Junk files penalty
    junk_mb = junk_bytes / (1024 * 1024)
    if junk_mb >= 1024:
        junk_pen = 8
        recs.append(f"Over {junk_mb / 1024:.1f} GB of temporary/junk files found. Clean safely via Junk Cleaner.")
    elif junk_mb >= 250:
        junk_pen = 4
        recs.append(f"{junk_mb:.0f} MB of temporary files can be safely reviewed in Junk Cleaner.")
    else:
        junk_pen = 0
    if junk_bytes > 0:
        breakdown.append({"factor": "Temporary Files", "value": f"{junk_mb:.0f} MB", "penalty": junk_pen})
        score -= junk_pen

    score = max(0, min(100, int(score)))
    if score >= 85:
        label = "Optimal"
    elif score >= 65:
        label = "Good"
    elif score >= 45:
        label = "Needs Attention"
    else:
        label = "Critical"

    if not recs:
        recs.append("System is running smoothly. Keep Defender updated and review startup apps periodically.")

    return score, label, breakdown, recs
