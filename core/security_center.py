"""Smart Security Center with real Microsoft Defender integration, heuristic triage, and safe Quarantine."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import subprocess
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.config import (
    IS_WINDOWS,
    PUA_KEYWORDS,
    QUARANTINE_DIR,
    RISKY_EXTENSIONS,
)
from core.database import Database
from core.logger import get_logger
from core.platform_utils import (
    find_executable,
    is_protected_system_path,
    run_powershell_json,
)
from core.startup_manager import StartupManager

log = get_logger("security_center")

_DOUBLE_EXT_TRIGGERS = (
    ".pdf.exe", ".doc.exe", ".docx.exe", ".xls.exe", ".xlsx.exe",
    ".jpg.exe", ".png.exe", ".txt.exe", ".mp3.exe", ".mp4.exe",
    ".zip.exe", ".pdf.scr", ".jpg.scr", ".doc.vbs", ".txt.ps1",
    ".pdf.bat", ".docx.js",
)


@dataclass
class DefenderStatus:
    available: bool
    enabled: bool | None
    realtime_protection: bool | None
    antivirus_signature_age_days: int | None
    engine_version: str
    last_quick_scan: str
    mpcmdrun_path: str
    message: str


@dataclass
class SecurityFinding:
    path: str
    name: str
    classification: str  # "essential", "trusted", "unknown", "pua", "malicious"
    severity: str        # "info", "low", "medium", "high", "critical"
    engine: str          # "Microsoft Defender" or "Heuristic Triage"
    reason: str
    sha256: str = ""
    file_size: int = 0
    quarantinable: bool = True


def compute_sha256(path: Path, max_bytes: int = 32 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    read = 0
    with path.open("rb") as f:
        while read < max_bytes:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
            read += len(chunk)
    return h.hexdigest()


def shannon_entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = Counter(sample)
    total = len(sample)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


class SecurityCenter:
    """Integrates Microsoft Defender (Windows) with transparent heuristic file & startup auditing."""

    def __init__(self, db: Database | None = None, quarantine_dir: Path | None = None) -> None:
        self.db = db
        self.quarantine_dir = Path(quarantine_dir) if quarantine_dir else QUARANTINE_DIR
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.startup_mgr = StartupManager(db=db)

    def find_mpcmdrun(self) -> str | None:
        custom = self.db.get_setting("defender_path") if self.db else ""
        candidates = [custom] if custom else []
        if IS_WINDOWS:
            candidates.extend([
                r"C:\Program Files\Windows Defender\MpCmdRun.exe",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform",
                "MpCmdRun.exe",
            ])
            # Look inside versioned Defender platform directory if present
            plat_dir = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
            if plat_dir.exists():
                versions = sorted(plat_dir.glob("*/MpCmdRun.exe"), reverse=True)
                candidates = ([custom] if custom else []) + [str(v) for v in versions] + candidates
        return find_executable(candidates)

    def get_defender_status(self) -> DefenderStatus:
        """Query real Microsoft Defender status on Windows; report clearly if unavailable."""
        mp = self.find_mpcmdrun()
        if not IS_WINDOWS:
            return DefenderStatus(
                available=False,
                enabled=None,
                realtime_protection=None,
                antivirus_signature_age_days=None,
                engine_version="N/A (non-Windows host)",
                last_quick_scan="N/A",
                mpcmdrun_path="",
                message=(
                    "Microsoft Defender is only available on Windows. "
                    "Heuristic file triage and startup auditing are still active."
                ),
            )

        ok, out = run_powershell_json(
            "Get-MpComputerStatus | Select-Object "
            "AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,"
            "AMEngineVersion,QuickScanEndTime | ConvertTo-Json -Compress",
            timeout=10,
        )
        if not ok or not out:
            return DefenderStatus(
                available=bool(mp),
                enabled=None,
                realtime_protection=None,
                antivirus_signature_age_days=None,
                engine_version="Unknown",
                last_quick_scan="Unknown",
                mpcmdrun_path=mp or "",
                message=f"Could not query Get-MpComputerStatus: {out or 'no output'}",
            )
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return DefenderStatus(
                available=bool(mp),
                enabled=None,
                realtime_protection=None,
                antivirus_signature_age_days=None,
                engine_version="Unknown",
                last_quick_scan="Unknown",
                mpcmdrun_path=mp or "",
                message="Defender returned unparseable status output.",
            )

        enabled = bool(data.get("AntivirusEnabled", False))
        rt = bool(data.get("RealTimeProtectionEnabled", False))
        age = data.get("AntivirusSignatureAge")
        age_int = int(age) if isinstance(age, (int, float)) else None
        eng = str(data.get("AMEngineVersion") or "Unknown")
        last_scan = str(data.get("QuickScanEndTime") or "Never / Unknown")
        msg = "Microsoft Defender Real-Time Protection is active." if rt else (
            "Microsoft Defender is enabled, but Real-Time Protection is OFF!" if enabled
            else "Microsoft Defender Antivirus appears disabled or managed by another AV."
        )
        return DefenderStatus(
            available=True,
            enabled=enabled,
            realtime_protection=rt,
            antivirus_signature_age_days=age_int,
            engine_version=eng,
            last_quick_scan=last_scan,
            mpcmdrun_path=mp or "",
            message=msg,
        )

    def fetch_defender_threats(self) -> list[SecurityFinding]:
        """Retrieve confirmed threat detections directly from Microsoft Defender."""
        if not IS_WINDOWS:
            return []
        ok, out = run_powershell_json(
            "Get-MpThreatDetection -ErrorAction SilentlyContinue | "
            "Select-Object -First 50 ThreatID,SeverityID,Resources,ActionSuccess | ConvertTo-Json -Compress",
            timeout=10,
        )
        if not ok or not out:
            return []
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            return []
        items = parsed if isinstance(parsed, list) else [parsed]
        sev_map = {1: "low", 2: "medium", 4: "high", 5: "critical"}
        findings: list[SecurityFinding] = []
        for it in items:
            resources = it.get("Resources") or []
            res_str = str(resources[0]) if resources else f"ThreatID {it.get('ThreatID')}"
            sev_id = int(it.get("SeverityID") or 2)
            findings.append(
                SecurityFinding(
                    path=res_str,
                    name=Path(res_str.replace("file:_", "")).name or res_str,
                    classification="malicious",
                    severity=sev_map.get(sev_id, "high"),
                    engine="Microsoft Defender",
                    reason=f"Confirmed Defender detection (ThreatID={it.get('ThreatID')}, ActionSuccess={it.get('ActionSuccess')})",
                    quarantinable=False,  # Managed by Defender itself
                )
            )
        return findings

    def run_defender_scan(self, scan_type: str = "quick", target_path: str | None = None) -> dict[str, Any]:
        """Execute a real Microsoft Defender scan via MpCmdRun.exe (Windows only)."""
        start = time.monotonic()
        mp = self.find_mpcmdrun()
        if not IS_WINDOWS or not mp:
            msg = (
                "Microsoft Defender MpCmdRun.exe is not available on this OS. "
                "Use Custom Folder Heuristic Triage or run NEXUS PC on Windows for native Defender scanning."
            )
            return {
                "ok": False,
                "engine": "Microsoft Defender (Unavailable)",
                "duration_sec": round(time.monotonic() - start, 2),
                "output": msg,
                "findings": [],
            }

        if scan_type == "full":
            cmd = [mp, "-Scan", "-ScanType", "2"]
            label = "Full System"
        elif scan_type == "custom" and target_path:
            cmd = [mp, "-Scan", "-ScanType", "3", "-File", target_path]
            label = target_path
        else:
            cmd = [mp, "-Scan", "-ScanType", "1"]
            label = "Quick Scan"

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=3600 if scan_type == "full" else 600,
                creationflags=creation_flags,
            )
            dur = round(time.monotonic() - start, 2)
            out = (proc.stdout + "\n" + proc.stderr).strip()
            # MpCmdRun exit code 0 = clean, 2 = threats found
            findings = self.fetch_defender_threats() if proc.returncode == 2 else []
            status = "clean" if proc.returncode == 0 else ("threats_found" if proc.returncode == 2 else "error")
            if self.db:
                self.db.add_scan_record(
                    scan_type=f"defender_{scan_type}",
                    target_path=label,
                    engine="Microsoft Defender",
                    items_scanned=0,
                    findings_count=len(findings),
                    duration_sec=dur,
                    status=status,
                    summary=out[:400],
                )
                self.db.log_action("security_center", f"defender_{scan_type}_scan", label, status, f"{len(findings)} finding(s)")
            return {
                "ok": proc.returncode in (0, 2),
                "returncode": proc.returncode,
                "engine": "Microsoft Defender",
                "duration_sec": dur,
                "output": out or f"Defender exited with code {proc.returncode}.",
                "findings": findings,
                "status": status,
            }
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "engine": "Microsoft Defender",
                "duration_sec": round(time.monotonic() - start, 2),
                "output": "Microsoft Defender scan timed out.",
                "findings": [],
                "status": "timeout",
            }
        except OSError as exc:
            return {
                "ok": False,
                "engine": "Microsoft Defender",
                "duration_sec": round(time.monotonic() - start, 2),
                "output": f"Failed to run MpCmdRun.exe: {exc}",
                "findings": [],
                "status": "error",
            }

    def scan_path_heuristic(self, target_path: str | Path, max_files: int = 1000) -> dict[str, Any]:
        """Inspect files/folders using transparent heuristic risk indicators.

        IMPORTANT: This is a triage aid and NOT a replacement for Microsoft Defender
        signature-based malware detection.
        """
        start = time.monotonic()
        root = Path(target_path)
        if not root.exists():
            return {
                "ok": False,
                "engine": "Heuristic Triage",
                "items_scanned": 0,
                "duration_sec": 0.0,
                "findings": [],
                "message": f"Target path does not exist: {root}",
            }

        files: list[Path] = []
        if root.is_file():
            files = [root]
        else:
            for dirpath, _dirnames, filenames in os.walk(root):
                for fname in filenames:
                    files.append(Path(dirpath) / fname)
                    if len(files) >= max_files:
                        break
                if len(files) >= max_files:
                    break

        findings: list[SecurityFinding] = []
        for fpath in files:
            if fpath.is_symlink():
                continue
            finding = self._inspect_file_heuristic(fpath)
            if finding is not None:
                findings.append(finding)

        dur = round(time.monotonic() - start, 2)
        if self.db:
            self.db.add_scan_record(
                scan_type="heuristic_custom",
                target_path=str(root),
                engine="Heuristic Triage (not signature AV)",
                items_scanned=len(files),
                findings_count=len(findings),
                duration_sec=dur,
                status="completed",
                summary=f"Inspected {len(files)} file(s); {len(findings)} suspicious indicator(s).",
            )
            self.db.log_action(
                "security_center",
                "heuristic_scan",
                str(root),
                "success",
                f"Scanned {len(files)} files, flagged {len(findings)} item(s)",
            )
        return {
            "ok": True,
            "engine": "Heuristic Triage (supplemental to Microsoft Defender)",
            "items_scanned": len(files),
            "duration_sec": dur,
            "findings": findings,
            "message": f"Scanned {len(files)} file(s) in {dur:.2f}s. Found {len(findings)} item(s) worth reviewing.",
        }

    def _inspect_file_heuristic(self, fpath: Path) -> SecurityFinding | None:
        name = fpath.name
        low_name = name.lower()
        low_path = str(fpath).lower()
        suffix = fpath.suffix.lower()

        try:
            stat = fpath.stat()
        except OSError:
            return None

        if is_protected_system_path(fpath):
            return None

        reasons: list[str] = []
        severity = "low"
        classification = "unknown"

        # 1. Double-extension disguise (e.g. invoice.pdf.exe)
        if any(low_name.endswith(trig) for trig in _DOUBLE_EXT_TRIGGERS):
            reasons.append("Disguised double extension (common social-engineering indicator)")
            severity = "high"
            classification = "pua"

        # 2. PUA / unwanted software keywords
        if any(kw in low_name for kw in PUA_KEYWORDS):
            reasons.append("Filename matches known PUA/adware/miner keyword")
            if severity != "high":
                severity = "medium"
            classification = "pua"

        # 3. Risky executable/script inside Temp folder
        if suffix in RISKY_EXTENSIONS and ("\\temp\\" in low_path or "/tmp/" in low_path or "appdata\\local\\temp" in low_path):
            reasons.append(f"Executable/script ({suffix}) located in a temporary folder")
            if severity == "low":
                severity = "medium"

        # 4. PE header + high entropy (packed/obfuscated binary heuristic)
        if suffix in (".exe", ".dll", ".scr") and 4096 <= stat.st_size <= 50 * 1024 * 1024:
            try:
                with fpath.open("rb") as f:
                    header = f.read(65536)
                if header.startswith(b"MZ"):
                    ent = shannon_entropy(header)
                    if ent >= 7.25:
                        reasons.append(f"Windows executable with high entropy ({ent:.2f}/8.0) — possibly packed or encrypted")
                        if severity == "low":
                            severity = "medium"
            except OSError:
                pass

        # 5. Suspicious script payload markers (lightweight static text check)
        if suffix in (".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta") and stat.st_size <= 1024 * 1024:
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore").lower()
                markers = [
                    ("frombase64string", "Base64-encoded payload decoding"),
                    ("-encodedcommand", "Obfuscated PowerShell encoded command"),
                    ("invoke-expression", "Dynamic code execution (Invoke-Expression)"),
                    ("downloadstring", "Remote payload download attempt"),
                    ("wscript.shell", "Windows Script Host shell execution"),
                ]
                hits = [desc for tok, desc in markers if tok in text]
                if hits:
                    reasons.append("Suspicious script patterns: " + ", ".join(hits[:2]))
                    severity = "high"
                    classification = "pua"
            except OSError:
                pass

        if not reasons:
            return None

        try:
            sha = compute_sha256(fpath)
        except OSError:
            sha = ""

        return SecurityFinding(
            path=str(fpath),
            name=name,
            classification=classification,
            severity=severity,
            engine="Heuristic Triage",
            reason="; ".join(reasons),
            sha256=sha,
            file_size=int(stat.st_size),
            quarantinable=True,
        )

    def audit_startup_entries(self) -> list[SecurityFinding]:
        """Audit startup items for suspicious locations, PUA names, or script hosts."""
        findings: list[SecurityFinding] = []
        for entry in self.startup_mgr.list_entries():
            if entry.risk_level in ("medium", "high"):
                findings.append(
                    SecurityFinding(
                        path=entry.command,
                        name=f"Startup: {entry.name}",
                        classification="pua" if entry.risk_level == "high" else "unknown",
                        severity=entry.risk_level,
                        engine="Startup Security Audit",
                        reason=entry.risk_reason,
                        quarantinable=False,
                    )
                )
        return findings

    # --- Safe Quarantine Vault ---
    def quarantine_file(self, file_path: str | Path, severity: str = "medium", reason: str = "User requested") -> tuple[bool, str]:
        """Safely move a suspicious non-system file into the encrypted-extension quarantine vault."""
        src = Path(file_path)
        if not src.exists() or not src.is_file():
            return False, f"File not found: {src}"
        if is_protected_system_path(src):
            return False, f"Refusing to quarantine protected system file: {src}"

        try:
            sha = compute_sha256(src)
            size = int(src.stat().st_size)
            vault_name = f"{uuid.uuid4().hex}.quarantine"
            dst = self.quarantine_dir / vault_name
            shutil.move(str(src), str(dst))
            if not IS_WINDOWS:
                os.chmod(dst, 0o600)
            if self.db:
                self.db.add_quarantine_item(
                    original_path=str(src),
                    quarantine_path=str(dst),
                    sha256=sha,
                    file_size=size,
                    severity=severity,
                    reason=reason,
                )
                self.db.log_action("security_center", "quarantine", str(src), "success", reason)
            msg = f"Quarantined '{src.name}' safely (SHA-256: {sha[:12]}...)."
            log.info(msg)
            return True, msg
        except (PermissionError, OSError) as exc:
            return False, f"Failed to quarantine '{src.name}': {exc}"

    def restore_quarantined_item(self, item_id: int) -> tuple[bool, str]:
        """Restore a quarantined file back to its original location."""
        if not self.db:
            return False, "Database unavailable."
        items = [it for it in self.db.get_quarantine_items(active_only=True) if it["id"] == item_id]
        if not items:
            return False, "Quarantine record not found."
        rec = items[0]
        src = Path(rec["quarantine_path"])
        dst = Path(rec["original_path"])
        if not src.exists():
            return False, f"Quarantined file missing from vault: {src}"
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            self.db.update_quarantine_status(item_id, "restored")
            self.db.log_action("security_center", "quarantine_restore", str(dst), "success", "Restored by user")
            return True, f"Restored '{dst.name}' to '{dst.parent}'."
        except (PermissionError, OSError) as exc:
            return False, f"Failed to restore file: {exc}"

    def delete_quarantined_item(self, item_id: int) -> tuple[bool, str]:
        """Permanently delete a quarantined file after user confirmation."""
        if not self.db:
            return False, "Database unavailable."
        items = [it for it in self.db.get_quarantine_items(active_only=True) if it["id"] == item_id]
        if not items:
            return False, "Quarantine record not found."
        rec = items[0]
        src = Path(rec["quarantine_path"])
        try:
            if src.exists():
                src.unlink()
            self.db.update_quarantine_status(item_id, "deleted")
            self.db.log_action("security_center", "quarantine_delete", rec["original_path"], "success", "Permanently deleted by user")
            return True, f"Permanently deleted quarantined item '{Path(rec['original_path']).name}'."
        except OSError as exc:
            return False, f"Failed to delete quarantined item: {exc}"
