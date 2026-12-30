"""Tests for core modules: database, monitor, processes, startup, cleaner, security, VPN, booster, notifications."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from core.database import Database
from core.junk_cleaner import JunkCleaner
from core.notifications import NotificationManager
from core.performance_booster import PerformanceBooster
from core.platform_utils import format_bytes, format_duration, is_protected_system_path
from core.process_manager import ProcessManager, classify_process
from core.security_center import SecurityCenter
from core.startup_manager import StartupManager, assess_startup_risk
from core.system_monitor import SystemMonitor, compute_health_score
from core.vpn_manager import VpnManager


def test_database_settings_logs_quarantine_vpn(tmp_path: Path) -> None:
    db = Database(tmp_path / "test.db")
    try:
        assert db.get_int("monitor_interval_ms") == 1500
        db.set_setting("monitor_interval_ms", 2000)
        db.set_setting("notifications_enabled", False)
        assert db.get_int("monitor_interval_ms") == 2000
        assert db.get_bool("notifications_enabled") is False

        log_id = db.log_action("tester", "check", "target", "success", "ok", {"undo": 1})
        assert log_id > 0
        logs = db.get_action_logs(limit=5)
        assert len(logs) == 1 and logs[0]["module"] == "tester"

        qid = db.add_quarantine_item("/a/b.exe", str(tmp_path / "q.quarantine"), "abc", 123, "high", "test")
        assert len(db.get_quarantine_items(active_only=True)) == 1
        db.update_quarantine_status(qid, "restored")
        assert len(db.get_quarantine_items(active_only=True)) == 0

        db.add_vpn_profile("HomeWG", "wireguard", "Frankfurt", str(tmp_path / "home.conf"), True, False)
        profs = db.get_vpn_profiles()
        assert len(profs) == 1 and profs[0]["name"] == "HomeWG"
        db.clear_vpn_profiles()
        assert db.get_vpn_profiles() == []

        db.reset_settings()
        assert db.get_int("monitor_interval_ms") == 1500
    finally:
        db.close()


def test_system_monitor_real_snapshot_and_health_score() -> None:
    mon = SystemMonitor()
    snap = mon.sample(startup_count=3, suspicious_count=0, security_healthy=True)
    assert 0.0 <= snap.cpu_percent <= 100.0
    assert 0.0 <= snap.ram_percent <= 100.0
    assert snap.ram_total_bytes > 0
    assert snap.running_processes > 0
    assert 0 <= snap.health_score <= 100
    assert snap.recommendations

    # High suspicious + high startup lowers health score noticeably
    bad_score, bad_label, _, _ = compute_health_score(
        snap, startup_count=16, suspicious_count=3, security_healthy=False, junk_bytes=2 * 1024 * 1024 * 1024
    )
    assert bad_score < snap.health_score
    assert bad_label in ("Optimal", "Good", "Needs Attention", "Critical")


def test_process_classification_and_safety_blocks(tmp_path: Path) -> None:
    cls, desc, prot = classify_process("lsass.exe", r"C:\Windows\System32\lsass.exe", 500)
    assert cls == "essential" and prot is True

    cls, desc, prot = classify_process("MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe", 999)
    assert cls == "essential" and prot is True

    cls, desc, prot = classify_process("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", 2000)
    assert cls == "trusted" and prot is False

    cls, desc, prot = classify_process("DriverBoosterSetup.exe", r"C:\Users\me\Downloads\DriverBoosterSetup.exe", 3000)
    assert cls == "pua" and prot is False

    db = Database(tmp_path / "p.db")
    pm = ProcessManager(db=db)
    procs = pm.list_processes(limit=50)
    assert len(procs) > 0
    # Refuses to terminate self
    ok, msg = pm.terminate_process(os.getpid())
    assert ok is False and "Refusing" in msg
    db.close()


def test_startup_manager_toggle_and_backup_restore(tmp_path: Path) -> None:
    autostart = tmp_path / "autostart"
    autostart.mkdir()
    desktop_file = autostart / "demo.desktop"
    desktop_file.write_text("[Desktop Entry]\nType=Application\nName=DemoApp\nExec=/tmp/suspicious_miner\n", encoding="utf-8")

    db = Database(tmp_path / "s.db")
    sm = StartupManager(db=db, custom_autostart_dir=autostart)

    entries = sm.list_entries()
    assert len(entries) == 1
    assert entries[0].name == "DemoApp"
    assert entries[0].enabled is True
    assert entries[0].risk_level == "high"

    # First baseline call establishes baseline cleanly
    assert sm.detect_new_entries() == []
    # Add a new entry
    new_file = autostart / "newapp.desktop"
    new_file.write_text("[Desktop Entry]\nType=Application\nName=NewApp\nExec=/usr/bin/true\n", encoding="utf-8")
    newly_detected = sm.detect_new_entries()
    assert len(newly_detected) == 1 and newly_detected[0].name == "NewApp"

    # Disable DemoApp and verify reversible restore
    ok, _ = sm.set_enabled(entries[0], False)
    assert ok is True
    after_disable = [e for e in sm.list_entries() if e.name == "DemoApp"][0]
    assert after_disable.enabled is False

    ok, _ = sm.restore_latest_backup()
    assert ok is True
    after_restore = [e for e in sm.list_entries() if e.name == "DemoApp"][0]
    assert after_restore.enabled is True
    db.close()


def test_junk_cleaner_dry_run_and_safe_clean(tmp_path: Path) -> None:
    junk_dir = tmp_path / "temp_junk"
    junk_dir.mkdir()
    f1 = junk_dir / "old_cache.tmp"
    f2 = junk_dir / "big_log.log"
    f1.write_bytes(b"a" * 2048)
    f2.write_bytes(b"b" * 4096)

    db = Database(tmp_path / "j.db")
    cleaner = JunkCleaner(db=db, extra_targets=[("Test Cache", junk_dir)])
    items = cleaner.scan()
    assert len(items) == 2
    summary = cleaner.summarize_by_category(items)
    assert summary["Test Cache"]["bytes"] == 6144

    res = cleaner.clean_items([items[0]])
    assert res["removed_count"] == 1
    assert len(cleaner.scan()) == 1
    db.close()


def test_security_center_heuristics_and_quarantine(tmp_path: Path) -> None:
    scan_dir = tmp_path / "downloads"
    scan_dir.mkdir()
    suspect_double = scan_dir / "invoice.pdf.exe"
    suspect_double.write_bytes(b"MZ" + b"\x00" * 512)
    suspect_script = scan_dir / "dropper.ps1"
    suspect_script.write_text("Invoke-Expression ([System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('abc')))", encoding="utf-8")
    benign = scan_dir / "notes.txt"
    benign.write_text("Hello world", encoding="utf-8")

    db = Database(tmp_path / "sec.db")
    sec = SecurityCenter(db=db, quarantine_dir=tmp_path / "vault")

    st = sec.get_defender_status()
    assert isinstance(st.message, str)

    res = sec.scan_path_heuristic(scan_dir)
    assert res["ok"] is True
    assert res["items_scanned"] == 3
    names = {f.name for f in res["findings"]}
    assert "invoice.pdf.exe" in names
    assert "dropper.ps1" in names
    assert "notes.txt" not in names

    # Quarantine & restore round-trip
    ok, _ = sec.quarantine_file(suspect_double, severity="high", reason="double extension")
    assert ok is True
    assert not suspect_double.exists()
    q_items = db.get_quarantine_items(active_only=True)
    assert len(q_items) == 1

    ok, _ = sec.restore_quarantined_item(q_items[0]["id"])
    assert ok is True
    assert suspect_double.exists()

    # Quarantine & permanent delete
    ok, _ = sec.quarantine_file(suspect_script, severity="high", reason="script marker")
    assert ok is True
    q_items = db.get_quarantine_items(active_only=True)
    ok, _ = sec.delete_quarantined_item(q_items[0]["id"])
    assert ok is True
    assert not suspect_script.exists()
    db.close()


def test_vpn_manager_validation_and_honest_status(tmp_path: Path) -> None:
    db = Database(tmp_path / "vpn.db")
    vpn = VpnManager(db=db, config_dir=tmp_path / "profiles")

    bad_cfg = tmp_path / "bad.conf"
    bad_cfg.write_text("not a valid wireguard config", encoding="utf-8")
    ok, msg = vpn.import_profile("BadWG", "wireguard", "Test", bad_cfg)
    assert ok is False and "missing" in msg.lower()

    good_wg = tmp_path / "good.conf"
    good_wg.write_text("[Interface]\nPrivateKey = placeholder\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = placeholder\nEndpoint = 1.2.3.4:51820\n", encoding="utf-8")
    ok, _ = vpn.import_profile("GoodWG", "wireguard", "Frankfurt", good_wg, auto_reconnect=True)
    assert ok is True
    assert len(vpn.list_profiles()) == 1

    # Must NOT claim connected without an active tunnel
    status = vpn.get_status()
    assert status.connected is False

    ok, _ = vpn.clear_all_settings()
    assert ok is True and vpn.list_profiles() == []
    db.close()


def test_performance_booster_workflow(tmp_path: Path) -> None:
    junk_dir = tmp_path / "boost_junk"
    junk_dir.mkdir()
    (junk_dir / "junk.tmp").write_bytes(b"z" * 4096)

    db = Database(tmp_path / "b.db")
    booster = PerformanceBooster(
        db=db,
        junk_cleaner=JunkCleaner(db=db, extra_targets=[("Temp", junk_dir)]),
    )
    plan = booster.analyze()
    assert any(a.action_id == "clean_junk" for a in plan.actions)

    # Execute ONLY clean_junk (never touches unselected processes)
    res = booster.execute(plan, {"clean_junk"})
    assert res.executed_count == 1
    assert res.freed_disk_bytes == 4096
    assert res.failed_count == 0
    db.close()


def test_notifications_deduplication(tmp_path: Path) -> None:
    db = Database(tmp_path / "n.db")
    db.set_setting("cpu_alert_threshold", 10)
    notifier = NotificationManager(db=db, cooldown_sec=60.0)
    mon = SystemMonitor()
    snap = mon.sample()
    snap.cpu_percent = 95.0

    first = notifier.evaluate_snapshot(snap)
    assert any(a.key == "high_cpu" for a in first)
    # Cooldown prevents spam
    second = notifier.evaluate_snapshot(snap)
    assert not any(a.key == "high_cpu" for a in second)

    # VPN disconnect transition alert
    assert notifier.notify_vpn_state(True) is None
    disc = notifier.notify_vpn_state(False)
    assert disc is not None and disc.key == "vpn_disconnected"
    db.close()


def test_formatting_and_path_guards() -> None:
    assert format_bytes(1024) == "1.0 KB"
    assert format_duration(3661) == "01:01:01"
    protected_sample = r"C:\Windows\System32\lsass.exe" if sys.platform == "win32" else "/usr/bin/python3"
    assert is_protected_system_path(protected_sample) is True
    risk, _, _ = assess_startup_risk("EvilUpdate", r"C:\Users\me\AppData\Local\Temp\evil.exe")
    assert risk == "high"
