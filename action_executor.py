import os
import signal
import logging
import ipaddress
import subprocess
from typing import Dict, Any
from database import (
    create_pending_action,
    get_pending_action_by_id,
    update_pending_action_status,
    log_auth_event,
)
from event_bus import event_bus
from notifications import telegram_notifier

logger = logging.getLogger(__name__)

ALLOWED_ACTION_TYPES = {"block_ip", "unblock_ip", "reload_nginx", "kill_process"}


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
        return {"ok": False, "error": normalized_or_err}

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
    }


def reject_pending_action(action_id: int, username: str, client_ip: str = "") -> Dict[str, Any]:
    action = get_pending_action_by_id(action_id)
    if not action:
        return {"ok": False, "error": f"Action #{action_id} not found."}
    if action["status"] != "pending":
        return {"ok": False, "error": f"Action #{action_id} is already '{action['status']}'."}

    update_pending_action_status(action_id, "rejected", username, "Rejected by administrator.")
    log_auth_event(username, f"action:reject:{action['action_type']}:{action['target']}", client_ip, "rejected")

    event_bus.emit(
        event_type="action_resolved",
        source="HumanApproval",
        message=f"User '{username}' REJECTED action #{action_id} ({action['action_type']} {action['target']}).",
        level="warn",
    )
    return {"ok": True, "action_id": action_id, "status": "rejected"}
