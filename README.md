# NEXUS PC — All-in-One Windows Optimization & Security Suite

A modern, modular, safety-first Windows desktop application built with **Python 3.12**, **PySide6**, **psutil**, and **SQLite**, integrating directly with **Microsoft Defender**, **Windows Registry / Startup Folders**, and **WireGuard / OpenVPN**.

## Key Principles
- **No fake metrics or simulated security/VPN states.**
- **Never terminates critical Windows processes, drivers, or security software** (Defender, Firewall, LSASS, CSRSS, `svchost.exe`, `explorer.exe`, etc.).
- **Never deletes protected OS files** or modifies Windows Registry without explicit user confirmation and SQLite backup.
- **Standard-user by default** — Administrator/UAC elevation is requested only when modifying HKLM startup items, installing WireGuard tunnels, or closing privileged processes.

## Application Modules
1. **Dashboard** — Animated PC health score ring, real-time CPU/RAM/Disk/Network cards, scrolling area charts, security & VPN badges, startup/suspicious counts, recommendations, and prominent **QUICK BOOST** button.
2. **Performance Booster** — Resource-heavy app detector, safe Quick Boost workflow (`Analyze → Propose → Confirm → Execute → Results`), undo startup change, and SQLite audit log.
3. **Process Manager** — Searchable/sortable live process viewer with safety classification (`ESSENTIAL`, `TRUSTED`, `UNKNOWN`, `PUA`), human-readable app descriptions, and locked protection for critical processes.
4. **Startup Manager** — Enumerates Windows Registry (`HKCU Run`, `HKCU RunOnce`, `HKLM Run`) and Startup Folders (or `~/.config/autostart` on Linux). Every enable/disable is backed up to SQLite for one-click restore.
5. **Smart Security Center** —
   - Real **Microsoft Defender** integration (`Get-MpComputerStatus`, `Get-MpThreatDetection`, `MpCmdRun.exe`).
   - Transparent **Heuristic File & Folder Triage** (double extensions, PUA keywords, risky temp executables, high-entropy packed PE binaries, suspicious script patterns) clearly labeled as supplemental triage rather than a replacement AV.
   - **Startup Security Audit**.
   - Safe **Quarantine Vault** (move with SHA-256 hash, restricted permissions, restore, or permanent delete).
6. **System Monitor** — CPU utilization/frequency/temperature (when hardware supports it), per-core bars, RAM/swap, GPU (`nvidia-smi`), storage volumes, battery % & health, network speed, and PC Health Score breakdown.
7. **Junk Cleaner** — Read-only dry-run scan of safe temp/cache/WER/browser HTTP cache folders (never passwords, cookies, or protected OS paths) with checkboxes and selective deletion.
8. **VPN Module** — Real **WireGuard** (`.conf`) and **OpenVPN** (`.ovpn`) tunnel management, verified interface status, explicit public IP lookup (`api.ipify.org`), connection duration, interface TX/RX speed, auto-reconnect & kill switch preferences, and clear settings.
9. **Settings** — Monitoring interval, CPU/RAM/disk alert thresholds, notification toggles, optional Defender/WireGuard/OpenVPN binary overrides, UAC relaunch (Windows), and rotating log viewer.

## Running From Source
```bash
pip install -r requirements.txt
python main.py
```

## Running Tests
```bash
QT_QPA_PLATFORM=offscreen pytest tests -v
```

## Building the Windows Executable (`.exe`)
PyInstaller must run on **Windows** to produce a native Windows binary (`dist\NexusPC\NexusPC.exe`):

1. On Windows, double-click **`build_windows.bat`**, or run:
   ```cmd
   pip install -r requirements.txt
   pyinstaller --noconfirm --clean nexus_pc.spec
   ```
2. Alternatively, push this project to GitHub — `.github/workflows/build-windows.yml` runs `pytest` and builds `NexusPC-Windows` automatically on `windows-latest`.

## External Dependencies for Full Windows Features
| Feature | Dependency | Behavior When Absent |
|---|---|---|
| Malware scanning & real-time protection | Microsoft Defender (built into Windows 10/11) | Reports unavailable; Heuristic Triage & Startup Audit remain active |
| WireGuard tunnels | [WireGuard for Windows](https://www.wireguard.com/install/) (or `wireguard-tools` on Linux) | Reports backend missing; never fakes a connected status |
| OpenVPN tunnels | [OpenVPN Connect / Community Client](https://openvpn.net/community-downloads/) | Reports backend missing; never fakes a connected status |
| GPU utilization & temp | NVIDIA driver (`nvidia-smi`) | Displays `N/A` honestly |
| CPU temperature | Hardware ACPI / WMI thermal zone exposure | Displays `N/A` with reason |

## Project Layout
```text
nexus_pc/
├── main.py
├── nexus_pc.spec
├── build_windows.bat
├── requirements.txt
├── .github/workflows/build-windows.yml
├── assets/
│   ├── style.qss
│   └── icons/
├── core/
│   ├── config.py
│   ├── database.py
│   ├── logger.py
│   ├── platform_utils.py
│   ├── system_monitor.py
│   ├── process_manager.py
│   ├── startup_manager.py
│   ├── junk_cleaner.py
│   ├── security_center.py
│   ├── vpn_manager.py
│   ├── performance_booster.py
│   └── notifications.py
├── ui/
│   ├── context.py
│   ├── icons.py
│   ├── main_window.py
│   ├── widgets/ (cards.py, charts.py, dialogs.py, toast.py)
│   └── pages/   (9 module pages)
└── tests/       (unit + offscreen Qt UI smoke tests)
```
