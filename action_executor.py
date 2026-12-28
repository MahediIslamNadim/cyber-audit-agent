import os
import signal
import logging
import ipaddress
import subprocess
from typing import Dict, Any
from database import (
    append_action_audit_log,
    create_pending_action,
    get_pending_action_by_id,
    mark_action_rolled_back,
    update_pending_action_status,
    verify_action_audit_chain,
    log_auth_event,
)
from event_bus import event_bus
from notifications import telegram_notifier

logger = logging.getLogger(__name__)

ALLOWED_ACTION_TYPES = {"block_ip", "unblock_ip", "reload_nginx", "kill_process"}
REVERSIBLE_ACTION_TYPES = {"block_ip", "unblock_ip", "reload_nginx"}


def _get_whitelisted_ips() -> set[str]:
    raw = os.getenv("WHITELISTED_IPS", "127.0.0.1,::1")
    return {ip.strip() for ip in raw.split(",") if ip.strip()}


def _validate_action(action_type: str, target: str) -> tuple[bool, str]:
    if action_type not in ALLOWED_ACTION_TYPES:
        return False, f"Unsupported action_type '{action_type}'. Allowed: {sorted(ALLOWED_ACTION_TYPES)}"

    clean_target = (target or "").strip()
    if action_type in ("block_ip", "unblock_ip"):
        try:
            ip_obj = ipaddress.ip_address(clean_target)
        except ValueError:
            return False, f"Invalid IP address: '{clean_target}'"

        if action_type == "block_ip":
            if ip_obj.is_loopback or ip_obj.is_private or clean_target in _get_whitelisted_ips():
                return False, f"Safety guardrail: cannot block loopback/private/whitelisted IP '{clean_target}'."
        return True, str(ip_obj)

    if action_type == "kill_process":
        if not clean_target.isdigit():
            return False, f"PID must be a positive integer, got '{clean_target}'."
        pid = int(clean_target)
        if pid <= 100 or pid == os.getpid():
            return False, f"Safety guardrail: cannot terminate system or self PID {pid}."
        return True, str(pid)

    if action_type == "reload_nginx":
        return True, "nginx"

    return False, "Invalid action."


def propose_high_risk_action(
    action_type: str,
    target: str,
    reason: str,
    severity: str = "HIGH",
    cycle_num: int = 0,
    agent_name: str = "ServerMonitorAgent",
) -> Dict[str, Any]:
    """
    Queues a high-risk remediation action for Human-in-the-Loop approval in the Web Dashboard.
    Never executes automatically without an explicit Approve click.
    """
    ok, normalized_or_err = _validate_action(action_type, target)
    if not ok:
        return {"queued": False, "error": normalized_or_err}

    sev = (severity or "HIGH").upper()
    if sev not in ("HIGH", "MEDIUM", "LOW"):
        sev = "HIGH"

    action_id, is_new = create_pending_action(
        action_type=action_type,
        target=normalized_or_err,
        reason=reason,
        severity=sev,
        cycle_num=cycle_num,
        agent_name=agent_name,
    )

    if is_new:
        append_action_audit_log(
            action_id=action_id,
            event_type="proposed",
            action_type=action_type,
            target=normalized_or_err,
            actor=agent_name,
            status="pending",
            details=reason,
        )
        event_bus.emit(
            event_type="action_proposed",
            source=agent_name,
            message=f"Proposed high-risk action #{action_id}: {action_type} -> {normalized_or_err} (awaiting approval)",
            level="warn",
            meta={"action_id": action_id, "action_type": action_type, "target": normalized_or_err},
        )
        telegram_notifier.send_approval_request(
            action_id=action_id,
            action_type=action_type,
            target=normalized_or_err,
            reason=reason,
            severity=sev,
        )

    return {
        "queued": True,
        "action_id": action_id,
        "is_new": is_new,
        "status": "pending",
        "message": f"Action #{action_id} ({action_type} {normalized_or_err}) is awaiting human approval in the Web Dashboard.",
    }


def _run_privileged_cmd(cmd: list[str]) -> tuple[bool, str]:
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    full_cmd = cmd if is_root else ["sudo", "-n", *cmd]
    try:
        res = subprocess.run(full_cmd, capture_output=True, text=True, timeout=15, check=False)
        output = (res.stdout or res.stderr or "").strip()
        return res.returncode == 0, output or f"exit code {res.returncode}"
    except Exception as exc:
        return False, str(exc)


def approve_and_execute_action(action_id: int, username: str, client_ip: str = "") -> Dict[str, Any]:
    action = get_pending_action_by_id(action_id)
    if not action:
        return {"ok": False, "error": f"Action #{action_id} not found."}
    if action["status"] != "pending":
        return {"ok": False, "error": f"Action #{action_id} is already '{action['status']}'."}

    action_type = action["action_type"]
    target = action["target"]

    ok, normalized_or_err = _validate_action(action_type, target)
    if not ok:
        update_pending_action_status(action_id, "failed", username, normalized_or_err)
        append_action_audit_log(
            action_id=action_id,
            event_type="failed",
            action_type=action_type,
            target=target,
            actor=username,
            client_ip=client_ip,
            status="failed",
            details=normalized_or_err,
        )
        return {"ok": False, "error": normalized_or_err}

    append_action_audit_log(
        action_id=action_id,
        event_type="approved",
        action_type=action_type,
        target=normalized_or_err,
        actor=username,
        client_ip=client_ip,
        status="approved",
        details="Administrator approved execution.",
    )

    success = False
    output = ""

    if action_type == "block_ip":
        success, output = _run_privileged_cmd(["ufw", "deny", "from", normalized_or_err])
    elif action_type == "unblock_ip":
        success, output = _run_privileged_cmd(["ufw", "delete", "deny", "from", normalized_or_err])
    elif action_type == "reload_nginx":
        success, output = _run_privileged_cmd(["systemctl", "reload", "nginx"])
    elif action_type == "kill_process":
        try:
            os.kill(int(normalized_or_err), signal.SIGTERM)
            success = True
            output = f"Sent SIGTERM to PID {normalized_or_err}."
        except Exception as exc:
            success = False
            output = str(exc)

    final_status = "executed" if success else "failed"
    update_pending_action_status(action_id, final_status, username, output)
    log_auth_event(username, f"action:approve:{action_type}:{target}", client_ip, final_status)
    audit_entry = append_action_audit_log(
        action_id=action_id,
        event_type=final_status,
        action_type=action_type,
        target=normalized_or_err,
        actor=username,
        client_ip=client_ip,
        status=final_status,
        details=output,
    )

    event_bus.emit(
        event_type="action_resolved",
        source="HumanApproval",
        message=f"User '{username}' APPROVED action #{action_id} ({action_type} {target}) -> {final_status}: {output[:140]}",
        level="success" if success else "error",
    )
    return {
        "ok": success,
        "action_id": action_id,
        "status": final_status,
        "output": output,
        "audit_hash": audit_entry["entry_hash"],
    }


def reject_pending_action(action_id: int, username: str, client_ip: str = "") -> Dict[str, Any]:
    action = get_pending_action_by_id(action_id)
    if not action:
        return {"ok": False, "error": f"Action #{action_id} not found."}
    if action["status"] != "pending":
        return {"ok": False, "error": f"Action #{action_id} is already '{action['status']}'."}

    update_pending_action_status(action_id, "rejected", username, "Rejected by administrator.")
    log_auth_event(username, f"action:reject:{action['action_type']}:{action['target']}", client_ip, "rejected")
    audit_entry = append_action_audit_log(
        action_id=action_id,
        event_type="rejected",
        action_type=action["action_type"],
        target=action["target"],
        actor=username,
        client_ip=client_ip,
        status="rejected",
        details="Rejected by administrator.",
    )

    event_bus.emit(
        event_type="action_resolved",
        source="HumanApproval",
        message=f"User '{username}' REJECTED action #{action_id} ({action['action_type']} {action['target']}).",
        level="warn",
    )
    return {
        "ok": True,
        "action_id": action_id,
        "status": "rejected",
        "audit_hash": audit_entry["entry_hash"],
    }


def rollback_executed_action(action_id: int, username: str, client_ip: str = "") -> Dict[str, Any]:
    """Safely rolls back a previously executed reversible action and records it in the hash chain."""
    action = get_pending_action_by_id(action_id)
    if not action:
        return {"ok": False, "error": f"Action #{action_id} not found."}
    if action["status"] != "executed":
        return {
            "ok": False,
            "error": f"Action #{action_id} cannot be rolled back because its status is '{action['status']}'.",
        }
    if action.get("rollback_status") == "rolled_back":
        return {"ok": False, "error": f"Action #{action_id} has already been rolled back."}

    action_type = action["action_type"]
    target = action["target"]

    if action_type not in REVERSIBLE_ACTION_TYPES:
        err = f"Action type '{action_type}' is not automatically reversible."
        mark_action_rolled_back(action_id, "rollback_failed", username, err)
        audit_entry = append_action_audit_log(
            action_id=action_id,
            event_type="rollback_failed",
            action_type=action_type,
            target=target,
            actor=username,
            client_ip=client_ip,
            status="rollback_failed",
            details=err,
        )
        return {"ok": False, "action_id": action_id, "error": err, "audit_hash": audit_entry["entry_hash"]}

    success = False
    output = ""

    if action_type == "block_ip":
        ok, norm_target = _validate_action("unblock_ip", target)
        if not ok:
            output = norm_target
        else:
            success, output = _run_privileged_cmd(["ufw", "delete", "deny", "from", norm_target])
    elif action_type == "unblock_ip":
        ok, norm_target = _validate_action("block_ip", target)
        if not ok:
            output = norm_target
        else:
            success, output = _run_privileged_cmd(["ufw", "deny", "from", norm_target])
    elif action_type == "reload_nginx":
        cfg_ok, cfg_out = _run_privileged_cmd(["nginx", "-t"])
        if not cfg_ok:
            success = False
            output = f"Nginx config test failed before reload rollback: {cfg_out}"
        else:
            success, output = _run_privileged_cmd(["systemctl", "reload", "nginx"])

    rb_status = "rolled_back" if success else "rollback_failed"
    mark_action_rolled_back(action_id, rb_status, username, output)
    log_auth_event(username, f"action:rollback:{action_type}:{target}", client_ip, rb_status)
    audit_entry = append_action_audit_log(
        action_id=action_id,
        event_type=rb_status,
        action_type=action_type,
        target=target,
        actor=username,
        client_ip=client_ip,
        status=rb_status,
        details=output,
    )

    event_bus.emit(
        event_type="action_rolled_back",
        source="HumanApproval",
        message=f"User '{username}' ROLLED BACK action #{action_id} ({action_type} {target}) -> {rb_status}: {output[:140]}",
        level="success" if success else "error",
    )
    return {
        "ok": success,
        "action_id": action_id,
        "rollback_status": rb_status,
        "output": output,
        "audit_hash": audit_entry["entry_hash"],
    }


def get_audit_chain_status() -> Dict[str, Any]:
    """Returns tamper-evident hash chain verification status."""
    return verify_action_audit_chain()
