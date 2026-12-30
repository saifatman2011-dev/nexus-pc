"""Real WireGuard & OpenVPN tunnel integration — never simulates or fakes VPN protection."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from core.config import IS_WINDOWS, VPN_CONFIG_DIR
from core.database import Database
from core.logger import get_logger
from core.platform_utils import find_executable

log = get_logger("vpn_manager")

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]+")


@dataclass
class VpnBackendStatus:
    wireguard_exe: str | None
    wg_quick_exe: str | None
    openvpn_exe: str | None

    @property
    def any_available(self) -> bool:
        return bool(self.wireguard_exe or self.wg_quick_exe or self.openvpn_exe)


@dataclass
class VpnStatus:
    connected: bool
    active_profile: str
    protocol: str
    interface_name: str
    public_ip: str
    connected_seconds: float
    rx_bps: float
    tx_bps: float
    message: str
    backend_available: bool


class VpnManager:
    """Manages real WireGuard and OpenVPN tunnels using user-provided configuration files.

    Never stores passwords/keys in logs or SQLite, and never reports 'Connected'
    unless a real tunnel interface or backend command confirms it.
    """

    def __init__(self, db: Database | None = None, config_dir: Path | None = None) -> None:
        self.db = db
        self.config_dir = Path(config_dir) if config_dir else VPN_CONFIG_DIR
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self._active_profile_name: str = ""
        self._active_protocol: str = ""
        self._active_iface: str = ""
        self._connected_at: float | None = None
        self._openvpn_proc: subprocess.Popen[bytes] | None = None
        self._last_io: tuple[float, int, int] | None = None
        self._last_public_ip: str = ""

    def detect_backends(self) -> VpnBackendStatus:
        wg_custom = self.db.get_setting("wireguard_path") if self.db else ""
        ovpn_custom = self.db.get_setting("openvpn_path") if self.db else ""

        wg_candidates = [wg_custom] if wg_custom else []
        ovpn_candidates = [ovpn_custom] if ovpn_custom else []

        if IS_WINDOWS:
            wg_candidates.extend([
                r"C:\Program Files\WireGuard\wireguard.exe",
                "wireguard.exe",
            ])
            ovpn_candidates.extend([
                r"C:\Program Files\OpenVPN\bin\openvpn.exe",
                "openvpn.exe",
            ])
            wg_quick = None
        else:
            wg_candidates.append("wg")
            wg_quick = find_executable(["wg-quick"])
            ovpn_candidates.append("openvpn")

        return VpnBackendStatus(
            wireguard_exe=find_executable(wg_candidates),
            wg_quick_exe=wg_quick,
            openvpn_exe=find_executable(ovpn_candidates),
        )

    def import_profile(
        self,
        name: str,
        protocol: str,
        location: str,
        source_config_path: str | Path,
        auto_reconnect: bool = False,
        kill_switch: bool = False,
    ) -> tuple[bool, str]:
        """Validate and copy a user-supplied .conf (WireGuard) or .ovpn (OpenVPN) profile."""
        clean_name = _SAFE_NAME_RE.sub("_", name.strip()).strip("_")
        if not clean_name:
            return False, "Please enter a valid profile name (letters, numbers, dash, underscore)."

        proto = protocol.strip().lower()
        if proto not in ("wireguard", "openvpn"):
            return False, "Protocol must be 'wireguard' or 'openvpn'."

        src = Path(source_config_path)
        if not src.exists() or not src.is_file():
            return False, f"Config file not found: {src}"

        content = src.read_text(encoding="utf-8", errors="replace")
        if proto == "wireguard" and ("[Interface]" not in content or "[Peer]" not in content):
            return False, "Invalid WireGuard config: missing [Interface] or [Peer] section."
        if proto == "openvpn" and not any(k in content.lower() for k in ("remote ", "client")):
            return False, "Invalid OpenVPN config: missing 'client' or 'remote' directive."

        ext = ".conf" if proto == "wireguard" else ".ovpn"
        dst = self.config_dir / f"{clean_name}{ext}"
        shutil.copy2(src, dst)
        if not IS_WINDOWS:
            os.chmod(dst, 0o600)

        if self.db:
            self.db.add_vpn_profile(
                name=clean_name,
                protocol=proto,
                location=location.strip() or "Custom",
                config_path=str(dst),
                auto_reconnect=auto_reconnect,
                kill_switch=kill_switch,
            )
            self.db.log_action("vpn", "import_profile", clean_name, "success", f"Protocol={proto}, location={location}")
        return True, f"Imported {proto.title()} profile '{clean_name}' securely."

    def list_profiles(self) -> list[dict[str, Any]]:
        if not self.db:
            return []
        return self.db.get_vpn_profiles()

    def clear_all_settings(self) -> tuple[bool, str]:
        """Disconnect any active tunnel, wipe saved profiles, and remove copied configs."""
        if self._active_profile_name:
            self.disconnect()
        if self.db:
            self.db.clear_vpn_profiles()
            self.db.set_setting("vpn_auto_reconnect", False)
            self.db.set_setting("vpn_kill_switch", False)
            self.db.log_action("vpn", "clear_settings", "all", "success", "Cleared all VPN profiles and settings")
        for f in self.config_dir.iterdir():
            if f.is_file() and f.suffix.lower() in (".conf", ".ovpn"):
                try:
                    f.unlink()
                except OSError:
                    pass
        return True, "Cleared all saved VPN profiles and settings."

    def connect(self, profile: dict[str, Any]) -> tuple[bool, str]:
        """Attempt to establish a REAL encrypted VPN tunnel via WireGuard or OpenVPN."""
        backends = self.detect_backends()
        proto = str(profile.get("protocol", "")).lower()
        name = str(profile.get("name", ""))
        cfg_path = Path(str(profile.get("config_path", "")))
        if not cfg_path.exists():
            return False, f"Configuration file missing for profile '{name}': {cfg_path}"

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        if proto == "wireguard":
            if IS_WINDOWS:
                if not backends.wireguard_exe:
                    return False, (
                        "WireGuard is not installed. Install WireGuard for Windows "
                        "or set wireguard.exe path in Settings."
                    )
                try:
                    proc = subprocess.run(
                        [backends.wireguard_exe, "/installtunnelservice", str(cfg_path)],
                        capture_output=True,
                        text=True,
                        timeout=20,
                        creationflags=creation_flags,
                    )
                    if proc.returncode != 0:
                        err = (proc.stderr or proc.stdout).strip()
                        return False, f"WireGuard failed to connect (Administrator rights required): {err}"
                except OSError as exc:
                    return False, f"Failed to launch WireGuard: {exc}"
            else:
                if not backends.wg_quick_exe:
                    return False, (
                        "wg-quick is not installed on this system. Install wireguard-tools "
                        "or run NEXUS PC on Windows with WireGuard installed."
                    )
                try:
                    proc = subprocess.run(
                        [backends.wg_quick_exe, "up", str(cfg_path)],
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    if proc.returncode != 0:
                        err = (proc.stderr or proc.stdout).strip()
                        return False, f"wg-quick failed (root/CAP_NET_ADMIN required): {err}"
                except OSError as exc:
                    return False, f"Failed to launch wg-quick: {exc}"

            self._active_profile_name = name
            self._active_protocol = "wireguard"
            self._active_iface = cfg_path.stem
            self._connected_at = time.monotonic()
            self._last_io = None
            if self.db:
                self.db.log_action("vpn", "connect", name, "success", "WireGuard tunnel started")
            return True, f"WireGuard tunnel '{name}' started."

        elif proto == "openvpn":
            if not backends.openvpn_exe:
                return False, (
                    "OpenVPN is not installed. Install OpenVPN client or set openvpn.exe path in Settings."
                )
            try:
                cmd = [backends.openvpn_exe, "--config", str(cfg_path)]
                self._openvpn_proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    creationflags=creation_flags,
                )
                time.sleep(0.8)
                if self._openvpn_proc.poll() is not None:
                    err = (self._openvpn_proc.stderr.read() or b"").decode("utf-8", errors="replace").strip()
                    self._openvpn_proc = None
                    return False, f"OpenVPN exited immediately: {err[:300]}"
            except OSError as exc:
                return False, f"Failed to launch OpenVPN: {exc}"

            self._active_profile_name = name
            self._active_protocol = "openvpn"
            self._active_iface = "tun0"
            self._connected_at = time.monotonic()
            self._last_io = None
            if self.db:
                self.db.log_action("vpn", "connect", name, "success", "OpenVPN tunnel started")
            return True, f"OpenVPN tunnel '{name}' starting — verify tunnel interface status."

        return False, f"Unsupported VPN protocol: {proto}"

    def disconnect(self) -> tuple[bool, str]:
        """Disconnect the active WireGuard or OpenVPN tunnel."""
        backends = self.detect_backends()
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        name = self._active_profile_name
        proto = self._active_protocol
        ok = True
        msg = "No active VPN tunnel."

        if proto == "wireguard" and name:
            if IS_WINDOWS and backends.wireguard_exe:
                try:
                    proc = subprocess.run(
                        [backends.wireguard_exe, "/uninstalltunnelservice", self._active_iface or name],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        creationflags=creation_flags,
                    )
                    ok = proc.returncode == 0
                    msg = f"Disconnected WireGuard tunnel '{name}'." if ok else (proc.stderr or proc.stdout).strip()
                except OSError as exc:
                    ok, msg = False, str(exc)
            elif not IS_WINDOWS and backends.wg_quick_exe:
                cfg = self.config_dir / f"{self._active_iface or name}.conf"
                try:
                    proc = subprocess.run(
                        [backends.wg_quick_exe, "down", str(cfg)],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    ok = proc.returncode == 0
                    msg = f"Disconnected WireGuard tunnel '{name}'." if ok else (proc.stderr or proc.stdout).strip()
                except OSError as exc:
                    ok, msg = False, str(exc)
        elif proto == "openvpn":
            if self._openvpn_proc and self._openvpn_proc.poll() is None:
                self._openvpn_proc.terminate()
                try:
                    self._openvpn_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._openvpn_proc.kill()
            self._openvpn_proc = None
            msg = f"Disconnected OpenVPN tunnel '{name}'."

        self._active_profile_name = ""
        self._active_protocol = ""
        self._active_iface = ""
        self._connected_at = None
        self._last_io = None
        if self.db and name:
            self.db.log_action("vpn", "disconnect", name, "success" if ok else "failed", msg)
        return ok, msg

    def get_status(self) -> VpnStatus:
        """Inspect REAL network interfaces & backend state — never reports fake protection."""
        backends = self.detect_backends()
        connected = False
        iface = self._active_iface
        rx_bps = 0.0
        tx_bps = 0.0

        # Check live tunnel interfaces (WireGuard / OpenVPN tun/tap)
        try:
            if_addrs = psutil.net_if_stats()
            if iface and iface in if_addrs and if_addrs[iface].isup:
                connected = True
            else:
                for cand in if_addrs:
                    low = cand.lower()
                    if any(tok in low for tok in ("wireguard", "wg0", "tun0", "openvpn", "tap-windows")) and if_addrs[cand].isup:
                        if self._active_profile_name:
                            connected = True
                            iface = cand
                            break
        except Exception:
            pass

        if self._active_protocol == "openvpn" and self._openvpn_proc is not None:
            if self._openvpn_proc.poll() is not None:
                connected = False
                self._openvpn_proc = None

        if connected and iface:
            try:
                per_nic = psutil.net_io_counters(pernic=True)
                if iface in per_nic:
                    counters = per_nic[iface]
                    now_m = time.monotonic()
                    if self._last_io is not None:
                        dt = max(0.05, now_m - self._last_io[0])
                        rx_bps = max(0.0, (counters.bytes_recv - self._last_io[1]) / dt)
                        tx_bps = max(0.0, (counters.bytes_sent - self._last_io[2]) / dt)
                    self._last_io = (now_m, counters.bytes_recv, counters.bytes_sent)
            except Exception:
                pass

        duration = (time.monotonic() - self._connected_at) if (connected and self._connected_at) else 0.0

        if connected:
            msg = f"Encrypted tunnel active via {self._active_protocol.title()} ({iface})."
        elif self._active_profile_name:
            msg = "Tunnel requested, awaiting active interface confirmation."
        elif not backends.any_available:
            msg = "No VPN engine detected. Install WireGuard or OpenVPN to enable real encrypted tunnels."
        else:
            msg = "Disconnected — traffic is not routed through a VPN tunnel."

        return VpnStatus(
            connected=connected,
            active_profile=self._active_profile_name if connected else "",
            protocol=self._active_protocol if connected else "",
            interface_name=iface if connected else "",
            public_ip=self._last_public_ip,
            connected_seconds=duration,
            rx_bps=rx_bps,
            tx_bps=tx_bps,
            message=msg,
            backend_available=backends.any_available,
        )

    def fetch_public_ip(self, timeout: float = 4.0) -> str:
        """Query the user's current public IP via ipify when explicitly requested."""
        try:
            req = urllib.request.Request(
                "https://api.ipify.org?format=json",
                headers={"User-Agent": "NEXUS-PC/1.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                ip = str(data.get("ip", "")).strip()
                if ip:
                    self._last_public_ip = ip
                    return ip
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            log.debug("Public IP check failed: %s", exc)
        return "Unavailable"
