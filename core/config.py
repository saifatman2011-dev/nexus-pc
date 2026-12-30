"""Configuration, safe-list definitions, and application paths for NEXUS PC."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "NEXUS PC"
APP_VERSION = "1.0.0"
APP_TAGLINE = "All-in-One Windows Optimization & Security Suite"

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
IS_MACOS = sys.platform == "darwin"


def get_app_data_dir() -> Path:
    """Return a writable per-user application data directory."""
    if IS_WINDOWS:
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        path = base / "NexusPC"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
        path = base / "nexus_pc"
    path.mkdir(parents=True, exist_ok=True)
    return path


APP_DATA_DIR = get_app_data_dir()
DB_PATH = APP_DATA_DIR / "nexus_pc.db"
LOG_DIR = APP_DATA_DIR / "logs"
QUARANTINE_DIR = APP_DATA_DIR / "quarantine"
BACKUP_DIR = APP_DATA_DIR / "backups"
VPN_CONFIG_DIR = APP_DATA_DIR / "vpn_profiles"

for _d in (LOG_DIR, QUARANTINE_DIR, BACKUP_DIR, VPN_CONFIG_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Critical Windows processes that MUST NEVER be terminated.
CRITICAL_WINDOWS_PROCESSES: frozenset[str] = frozenset({
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "lsm.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "explorer.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "applicationframehost.exe",
    "wudfhost.exe",
    "spoolsv.exe",
    "audiodg.exe",
    "dashost.exe",
    "dllhost.exe",
    "wmiprvse.exe",
    "msdtc.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "wuauclt.exe",
    "usoclient.exe",
    "memory compression",
    "secure system",
    "ntoskrnl.exe",
    "hal.dll",
})

# Security / Antivirus / Firewall processes that MUST NEVER be terminated.
SECURITY_PROTECTED_PROCESSES: frozenset[str] = frozenset({
    "msmpeng.exe",
    "mssense.exe",
    "nissrv.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "defender.exe",
    "wdfilter.sys",
    "mpcmdrun.exe",
    "windefend",
    "avp.exe",
    "avguard.exe",
    "ekrn.exe",
    "mbamservice.exe",
    "bdagent.exe",
    "nortonsecurity.exe",
    "avgui.exe",
    "avastui.exe",
    "sophosui.exe",
})

# Critical Linux processes protected during cross-platform development/testing.
CRITICAL_LINUX_PROCESSES: frozenset[str] = frozenset({
    "systemd",
    "init",
    "kthreadd",
    "dbus-daemon",
    "dbus-broker",
    "journald",
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "networkmanager",
    "sshd",
    "xorg",
    "xwayland",
    "gnome-shell",
    "kwin_x11",
    "kwin_wayland",
    "pulseaudio",
    "pipewire",
    "wireplumber",
    "bash",
    "sh",
    "zsh",
    "login",
    "agetty",
    "polkitd",
    "ufw",
    "firewalld",
    "clamd",
})

PROTECTED_PROCESSES: frozenset[str] = (
    CRITICAL_WINDOWS_PROCESSES
    | SECURITY_PROTECTED_PROCESSES
    | CRITICAL_LINUX_PROCESSES
)

# Common trusted application publishers / process names with human-readable descriptions.
KNOWN_APP_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    # process_name_lower: (category, human-readable description)
    "chrome.exe": ("trusted", "Google Chrome web browser"),
    "chrome": ("trusted", "Google Chrome web browser"),
    "msedge.exe": ("trusted", "Microsoft Edge web browser"),
    "firefox.exe": ("trusted", "Mozilla Firefox web browser"),
    "firefox": ("trusted", "Mozilla Firefox web browser"),
    "brave.exe": ("trusted", "Brave privacy-focused web browser"),
    "code.exe": ("trusted", "Visual Studio Code editor"),
    "code": ("trusted", "Visual Studio Code editor"),
    "discord.exe": ("trusted", "Discord voice, video, and text chat"),
    "slack.exe": ("trusted", "Slack team messaging application"),
    "teams.exe": ("trusted", "Microsoft Teams collaboration client"),
    "ms-teams.exe": ("trusted", "Microsoft Teams collaboration client"),
    "spotify.exe": ("trusted", "Spotify music streaming client"),
    "steam.exe": ("trusted", "Steam gaming platform and launcher"),
    "steamwebhelper.exe": ("trusted", "Steam embedded web helper"),
    "epicgameslauncher.exe": ("trusted", "Epic Games Launcher"),
    "onedrive.exe": ("trusted", "Microsoft OneDrive cloud sync client"),
    "dropbox.exe": ("trusted", "Dropbox cloud storage sync client"),
    "notepad.exe": ("trusted", "Windows Notepad text editor"),
    "calc.exe": ("trusted", "Windows Calculator"),
    "winword.exe": ("trusted", "Microsoft Word document processor"),
    "excel.exe": ("trusted", "Microsoft Excel spreadsheet editor"),
    "powerpnt.exe": ("trusted", "Microsoft PowerPoint presentation editor"),
    "outlook.exe": ("trusted", "Microsoft Outlook email client"),
    "vlc.exe": ("trusted", "VLC media player"),
    "obs64.exe": ("trusted", "OBS Studio streaming and recording"),
    "zoom.exe": ("trusted", "Zoom video conferencing client"),
    "notepad++.exe": ("trusted", "Notepad++ source code editor"),
    "git.exe": ("trusted", "Git version control system"),
    "python.exe": ("trusted", "Python interpreter runtime"),
    "python3": ("trusted", "Python 3 interpreter runtime"),
    "node.exe": ("trusted", "Node.js JavaScript runtime"),
    "node": ("trusted", "Node.js JavaScript runtime"),
    "java.exe": ("trusted", "Java runtime environment"),
    "docker.exe": ("trusted", "Docker container engine"),
    "wireguard.exe": ("trusted", "WireGuard VPN tunnel manager"),
    "openvpn.exe": ("trusted", "OpenVPN encrypted tunnel client"),
    "powershell.exe": ("trusted", "Windows PowerShell automation shell"),
    "pwsh.exe": ("trusted", "PowerShell Core shell"),
    "cmd.exe": ("trusted", "Windows Command Prompt"),
    "taskmgr.exe": ("essential", "Windows Task Manager"),
    "msmpeng.exe": ("essential", "Microsoft Defender Antivirus core engine"),
    "securityhealthservice.exe": ("essential", "Windows Security Health Service"),
    "explorer.exe": ("essential", "Windows Shell (Desktop, Taskbar, File Explorer)"),
    "svchost.exe": ("essential", "Windows Service Host container"),
    "dwm.exe": ("essential", "Desktop Window Manager compositor"),
    "lsass.exe": ("essential", "Local Security Authority Subsystem Service"),
    "csrss.exe": ("essential", "Client/Server Runtime Subsystem"),
    "wininit.exe": ("essential", "Windows Initialization process"),
    "services.exe": ("essential", "Windows Service Control Manager"),
    "smss.exe": ("essential", "Windows Session Manager Subsystem"),
    "winlogon.exe": ("essential", "Windows Logon Manager"),
    "spoolsv.exe": ("essential", "Windows Print Spooler Service"),
    "audiodg.exe": ("essential", "Windows Audio Device Graph Isolation"),
    "systemd": ("essential", "Linux system and service manager"),
    "nexus_pc": ("trusted", "NEXUS PC optimization and security suite"),
}

# Known Potentially Unwanted Application (PUA) / adware name heuristics.
PUA_KEYWORDS: tuple[str, ...] = (
    "toolbar",
    "driverpack",
    "driverbooster",
    "opencandy",
    "bundleinstaller",
    "searchprotect",
    "browserhijack",
    "couponprinter",
    "pcoptimizerpro",
    "regcleanpro",
    "speedupmypc",
    "webcompanion",
    "asktoolbar",
    "conduit",
    "mypcbackup",
    "systweak",
    "uniblue",
    "installcore",
    "softonicdownloader",
    "miner",
    "xmrig",
)

# File extensions considered potentially risky when found in Temp/Downloads/Startup.
RISKY_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".msp", ".pif",
    ".com", ".cpl", ".reg", ".jar", ".lnk",
})

# Path prefixes that junk cleaner must NEVER delete from.
PROTECTED_SYSTEM_PATHS_WIN: tuple[str, ...] = (
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows\winsxs",
    r"c:\windows\boot",
    r"c:\windows\fonts",
    r"c:\windows\inf",
    r"c:\windows\drivers",
    r"c:\program files\windows defender",
    r"c:\programdata\microsoft\windows defender",
    r"c:\program files\common files\microsoft shared",
)

PROTECTED_SYSTEM_PATHS_LINUX: tuple[str, ...] = (
    "/bin", "/sbin", "/lib", "/lib64", "/usr", "/etc", "/boot",
    "/dev", "/proc", "/sys", "/root",
)

DEFAULT_SETTINGS: dict[str, str] = {
    "monitor_interval_ms": "1500",
    "cpu_alert_threshold": "90",
    "ram_alert_threshold": "88",
    "disk_alert_threshold": "90",
    "notifications_enabled": "true",
    "notify_high_cpu": "true",
    "notify_high_ram": "true",
    "notify_low_disk": "true",
    "notify_startup": "true",
    "notify_security": "true",
    "notify_vpn": "true",
    "vpn_auto_reconnect": "false",
    "vpn_kill_switch": "false",
    "defender_path": "",
    "wireguard_path": "",
    "openvpn_path": "",
    "minimize_to_tray": "true",
    "theme_accent": "#38BDF8",
}

RESOURCES_DIR = Path(__file__).resolve().parent.parent / "assets"
ICONS_DIR = RESOURCES_DIR / "icons"
STYLESHEET_PATH = RESOURCES_DIR / "style.qss"
