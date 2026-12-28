"""Tests for Step 10: Daily Scheduler Test Suite & Reliability Hardening."""

import asyncio
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import daily_scheduler
import database


def _init_temp_db(tmp_path: Path, monkeypatch) -> Path:
    db_file = tmp_path / "daily_scheduler_test.db"
    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    database.init_db()
    return db_file


def test_env_int_and_reload_config_clamping(monkeypatch) -> None:
    monkeypatch.setenv("DAILY_UPDATE_ENABLED", "false")
    monkeypatch.setenv("DAILY_UPDATE_HOUR", "99")
    monkeypatch.setenv("AUTO_PULL_DAILY_UPDATES", "true")
    monkeypatch.setenv("DB_RETENTION_DAYS", "1")

    sched = daily_scheduler.DailyMaintenanceScheduler()
    assert sched.enabled is False
    assert sched.run_hour == 23
    assert sched.auto_pull is True
    assert sched.retention_days == 3

    monkeypatch.setenv("DAILY_UPDATE_HOUR", "not-a-number")
    monkeypatch.setenv("DB_RETENTION_DAYS", "9999")
    sched.reload_config()
    assert sched.run_hour == 3
    assert sched.retention_days == 365


def test_db_retention_pruning_and_daily_digest_in_cycle(tmp_path: Path, monkeypatch) -> None:
    _init_temp_db(tmp_path, monkeypatch)

    # Seed one expired record (45 days old) and one recent record (2 days old)
    old_ts = (datetime.now() - timedelta(days=45)).strftime("%Y-%m-%d %H:%M:%S")
    new_ts = (datetime.now() - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")
    with database._db_conn() as conn:
        conn.execute(
            "INSERT INTO findings (iteration, target, severity, report, created_at) VALUES (1, 'app', 'HIGH', 'old', ?)",
            (old_ts,),
        )
        conn.execute(
            "INSERT INTO findings (iteration, target, severity, report, created_at) VALUES (2, 'app', 'LOW', 'new', ?)",
            (new_ts,),
        )
        conn.execute(
            "INSERT INTO auth_audit_logs (username, action, ip_address, status, created_at) VALUES ('admin', 'login', '127.0.0.1', 'success', ?)",
            (old_ts,),
        )
        conn.execute(
            "INSERT INTO auth_audit_logs (username, action, ip_address, status, created_at) VALUES ('admin', 'login', '127.0.0.1', 'success', ?)",
            (new_ts,),
        )

    captured_digest = {}
    monkeypatch.setattr(daily_scheduler.rule_engine, "reload", lambda: {"rules_loaded": 12})
    monkeypatch.setattr(
        daily_scheduler,
        "check_for_code_updates",
        lambda: {"ok": True, "update_available": False, "commits_behind": 0, "dirty_worktree": False},
    )

    def _fake_digest(stats, update_info):
        captured_digest["stats"] = stats
        captured_digest["update_info"] = update_info
        return {"sent": True}

    monkeypatch.setattr(daily_scheduler.telegram_notifier, "send_daily_digest", _fake_digest)
    monkeypatch.setenv("DB_RETENTION_DAYS", "30")
    monkeypatch.setenv("AUTO_PULL_DAILY_UPDATES", "false")

    sched = daily_scheduler.DailyMaintenanceScheduler()
    res = asyncio.run(sched.run_daily_cycle(trigger="test"))

    assert res["ok"] is True
    assert res["degraded"] is False
    assert res["prune"]["findings_deleted"] == 1
    assert res["prune"]["auth_logs_deleted"] == 1
    assert len(database.get_recent_findings(limit=10)) == 1
    assert len(database.get_recent_auth_logs(limit=10)) == 1
    assert captured_digest["stats"]["open_issues"] == 0
    assert res["daily_digest"]["sent"] is True


def test_fault_isolation_allows_cycle_to_complete_when_step_fails(tmp_path: Path, monkeypatch) -> None:
    _init_temp_db(tmp_path, monkeypatch)
    monkeypatch.setattr(daily_scheduler.rule_engine, "reload", lambda: {"rules_loaded": 5})
    monkeypatch.setattr(daily_scheduler, "prune_old_records", lambda days: (_ for _ in ()).throw(RuntimeError("disk full")))
    monkeypatch.setattr(
        daily_scheduler,
        "check_for_code_updates",
        lambda: {"ok": True, "update_available": False, "commits_behind": 0},
    )
    monkeypatch.setattr(
        daily_scheduler.telegram_notifier,
        "send_daily_digest",
        lambda stats, upd: {"sent": True},
    )

    sched = daily_scheduler.DailyMaintenanceScheduler()
    res = asyncio.run(sched.run_daily_cycle(trigger="fault-test"))

    assert res["ok"] is False
    assert res["degraded"] is True
    assert any("db_prune" in err for err in res["errors"])
    assert res["daily_digest"]["sent"] is True
    assert sched.last_run_at is not None
    assert sched.last_error is not None


def test_apply_code_update_rollback_and_timeout_classification(tmp_path: Path, monkeypatch) -> None:
    fake_script = tmp_path / "daily_update.sh"
    fake_script.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    monkeypatch.setattr(daily_scheduler, "UPDATE_SCRIPT", fake_script)

    # 1. pytest failure triggers rollback classification
    monkeypatch.setattr(
        daily_scheduler.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1,
            stdout="ERROR: pytest failed after update! Rolling back to a1b2c3d4...",
            stderr="",
        ),
    )
    rb = daily_scheduler.apply_code_update()
    assert rb["ok"] is False
    assert rb["rolled_back"] is True
    assert rb["rollback_reason"] == "pytest_failed"

    # 2. Fast-forward failure due to dirty worktree
    monkeypatch.setattr(
        daily_scheduler.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1,
            stdout="ERROR: Fast-forward pull failed (local uncommitted changes detected).",
            stderr="",
        ),
    )
    ff = daily_scheduler.apply_code_update()
    assert ff["ok"] is False
    assert ff["rolled_back"] is False
    assert ff["rollback_reason"] == "dirty_worktree_or_diverged"

    # 3. TimeoutExpired handled cleanly
    def _raise_timeout(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="bash", timeout=300)

    monkeypatch.setattr(daily_scheduler.subprocess, "run", _raise_timeout)
    to = daily_scheduler.apply_code_update()
    assert to["ok"] is False
    assert to["timeout"] is True
    assert to["rollback_reason"] == "timeout"

    # 4. Missing script handled cleanly
    monkeypatch.setattr(daily_scheduler, "UPDATE_SCRIPT", tmp_path / "missing.sh")
    missing = daily_scheduler.apply_code_update()
    assert missing["ok"] is False
    assert "not found" in missing["error"]


def test_auto_pull_skips_dirty_worktree_and_reports_rollback_event(tmp_path: Path, monkeypatch) -> None:
    _init_temp_db(tmp_path, monkeypatch)
    events = []
    monkeypatch.setattr(daily_scheduler.event_bus, "emit", lambda **kw: events.append(kw))
    monkeypatch.setattr(daily_scheduler.rule_engine, "reload", lambda: {"rules_loaded": 3})
    monkeypatch.setattr(daily_scheduler.telegram_notifier, "send_daily_digest", lambda s, u: {"sent": False})
    monkeypatch.setenv("AUTO_PULL_DAILY_UPDATES", "true")

    # Dirty worktree must skip apply_code_update completely
    apply_called = {"count": 0}
    monkeypatch.setattr(
        daily_scheduler,
        "apply_code_update",
        lambda: apply_called.__setitem__("count", apply_called["count"] + 1) or {"ok": True},
    )
    monkeypatch.setattr(
        daily_scheduler,
        "check_for_code_updates",
        lambda: {"ok": True, "update_available": True, "commits_behind": 2, "dirty_worktree": True},
    )

    sched = daily_scheduler.DailyMaintenanceScheduler()
    res_dirty = asyncio.run(sched.run_daily_cycle(trigger="dirty-test"))
    assert apply_called["count"] == 0
    assert res_dirty["auto_update_apply"]["skipped"] is True
    assert res_dirty["auto_update_apply"]["reason"] == "dirty_worktree"

    # Clean worktree calls apply_code_update and emits daily_update_rollback on pytest failure
    monkeypatch.setattr(
        daily_scheduler,
        "check_for_code_updates",
        lambda: {"ok": True, "update_available": True, "commits_behind": 1, "dirty_worktree": False},
    )
    monkeypatch.setattr(
        daily_scheduler,
        "apply_code_update",
        lambda: {"ok": False, "rolled_back": True, "rollback_reason": "pytest_failed", "output": "Rolling back"},
    )
    res_rb = asyncio.run(sched.run_daily_cycle(trigger="rollback-test"))
    assert res_rb["ok"] is False
    assert res_rb["degraded"] is True
    assert any(ev["event_type"] == "daily_update_rollback" for ev in events)


def test_overlap_guard_and_cross_event_loop_start_stop() -> None:
    sched = daily_scheduler.DailyMaintenanceScheduler()
    sched._is_running = True
    overlap = asyncio.run(sched.run_daily_cycle(trigger="overlap"))
    assert overlap["ok"] is False
    assert overlap["skipped"] is True
    sched._is_running = False

    async def _boot_and_stop():
        sched.start()
        await asyncio.sleep(0.01)
        sched.stop()
        await asyncio.sleep(0.01)

    # Running start/stop across two distinct event loops must never raise RuntimeError
    asyncio.run(_boot_and_stop())
    asyncio.run(_boot_and_stop())
