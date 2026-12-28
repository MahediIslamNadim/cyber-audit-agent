"""Tests for Step 8: Tamper-Evident Hash-Chained Action Audit Log & Safe Rollback."""

from pathlib import Path
import sqlite3

import action_executor
import database


def _init_temp_db(tmp_path: Path, monkeypatch) -> Path:
    db_file = tmp_path / "audit_chain_test.db"
    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    database.init_db()
    return db_file


def test_hash_chained_audit_log_records_lifecycle_and_verifies_cleanly(tmp_path: Path, monkeypatch) -> None:
    _init_temp_db(tmp_path, monkeypatch)
    monkeypatch.setattr(action_executor.telegram_notifier, "send_approval_request", lambda **_: None)
    monkeypatch.setattr(action_executor, "_run_privileged_cmd", lambda cmd: (True, f"OK: {' '.join(cmd)}"))

    proposed = action_executor.propose_high_risk_action(
        action_type="block_ip",
        target="8.8.4.4",
        reason="Repeated SSH brute-force attempts",
        severity="HIGH",
        cycle_num=1,
    )
    assert proposed["queued"] is True
    action_id = proposed["action_id"]

    approved = action_executor.approve_and_execute_action(action_id, username="nadim", client_ip="127.0.0.1")
    assert approved["ok"] is True
    assert approved["status"] == "executed"
    assert approved["audit_hash"]

    rolled = action_executor.rollback_executed_action(action_id, username="nadim", client_ip="127.0.0.1")
    assert rolled["ok"] is True
    assert rolled["rollback_status"] == "rolled_back"
    assert "ufw delete deny from 8.8.4.4" in rolled["output"]

    # Double rollback must be rejected
    second_rb = action_executor.rollback_executed_action(action_id, username="nadim", client_ip="127.0.0.1")
    assert second_rb["ok"] is False
    assert "already been rolled back" in second_rb["error"]

    # Verify cryptographic hash chain integrity
    chain = database.get_action_audit_chain(action_id=action_id)
    assert len(chain) == 4  # proposed -> approved -> executed -> rolled_back
    assert chain[-1]["prev_hash"] == database.GENESIS_HASH

    status = action_executor.get_audit_chain_status()
    assert status["valid"] is True
    assert status["total_entries"] == 4
    assert status["broken_at_id"] is None


def test_tamper_detection_catches_payload_modification_and_broken_links(tmp_path: Path, monkeypatch) -> None:
    db_file = _init_temp_db(tmp_path, monkeypatch)
    monkeypatch.setattr(action_executor.telegram_notifier, "send_approval_request", lambda **_: None)

    p1 = action_executor.propose_high_risk_action("block_ip", "1.1.1.1", "Probe 1")
    action_executor.reject_pending_action(p1["action_id"], username="nadim", client_ip="127.0.0.1")
    assert database.verify_action_audit_chain()["valid"] is True

    # Tamper with entry #1's target directly in SQLite
    conn = sqlite3.connect(db_file)
    conn.execute("UPDATE action_audit_chain SET target = '9.9.9.9' WHERE id = 1")
    conn.commit()
    conn.close()

    check = database.verify_action_audit_chain()
    assert check["valid"] is False
    assert check["broken_at_id"] == 1
    assert "Tampered payload" in (check["error"] or "")


def test_rollback_guardrails_block_non_reversible_and_private_ip_targets(tmp_path: Path, monkeypatch) -> None:
    _init_temp_db(tmp_path, monkeypatch)
    monkeypatch.setattr(action_executor.telegram_notifier, "send_approval_request", lambda **_: None)

    # 1. Pending action cannot be rolled back
    pending = action_executor.propose_high_risk_action("block_ip", "8.8.8.8", "Pending only")
    rb_pending = action_executor.rollback_executed_action(pending["action_id"], username="nadim")
    assert rb_pending["ok"] is False
    assert "cannot be rolled back" in rb_pending["error"]

    # 2. Executed kill_process is non-reversible and records rollback_failed
    monkeypatch.setattr(action_executor.os, "kill", lambda pid, sig: None)
    kp = action_executor.propose_high_risk_action("kill_process", "99999", "Suspicious miner")
    action_executor.approve_and_execute_action(kp["action_id"], username="nadim")
    rb_kp = action_executor.rollback_executed_action(kp["action_id"], username="nadim")
    assert rb_kp["ok"] is False
    assert "not automatically reversible" in rb_kp["error"]

    # 3. Rollback of unblock_ip on a private IP must be blocked by safety guardrail
    monkeypatch.setattr(action_executor, "_run_privileged_cmd", lambda cmd: (True, "deleted"))
    ub = action_executor.propose_high_risk_action("unblock_ip", "192.168.1.50", "Unblock local host")
    action_executor.approve_and_execute_action(ub["action_id"], username="nadim")
    rb_ub = action_executor.rollback_executed_action(ub["action_id"], username="nadim")
    assert rb_ub["ok"] is False
    assert "Safety guardrail" in rb_ub["output"]

    # Entire chain remains cryptographically valid despite failed rollbacks
    assert database.verify_action_audit_chain()["valid"] is True
