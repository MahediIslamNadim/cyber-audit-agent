import os
import ipaddress
import logging
import subprocess
from typing import Dict, Any, Set
from database import (
    create_pending_action,
    get_action_by_id,
    update_action_decision,
)
from event_bus import event_bus
from notifier import telegram_notifier

logger = logging.getLogger(__name__)

ALLOWED_ACTIONS = {"block_ip", "unblock_ip", "reload_nginx"}


def _get_whitelist_ips() -> Set[str]:
    raw = os.getenv("WHITELIST_IPS", "127.0.0.1,::1")
    ips = {item.strip() for item in raw.split(",") if item.strip()}
    ips.update({"127.0.0.1", "::1", "localhost"})
    return ips


def _validate_ip_target(ip_str: str) -> str:
    clean = (ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{clean}'") from exc

    whitelist = _get_whitelist_ips()
    if str(ip_obj) in whitelist or ip_obj.is_loopback or ip_obj.is_unspecified:
        raise ValueError(f"Safety guardrail: IP '{ip_obj}' is whitelisted/protected and cannot be blocked.")
    return str(ip_obj)


def _run_privileged_cmd(cmd: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    full_cmd = cmd if is_root else ["sudo", "-n", *cmd]
    return subprocess.run(
        full_cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def propose_action(
    action_type: str,
    target: str,
    reason: str,
    severity: str = "HIGH",
    proposed_by: str = "ServerMonitorAgent",
    iteration: int = 0,
) -> Dict[str, Any]:
    """Queues a high-risk defensive remediation action for Human-in-the-Loop approval."""
    clean_type = (action_type or "").strip().lower()
    if clean_type not in ALLOWED_ACTIONS:
        return {
            "queued": False,
            "error": f"Unsupported action_type '{clean_type}'. Allowed: {sorted(ALLOWED_ACTIONS)}",
        }

    clean_target = (target or "").strip()
    if clean_type in ("block_ip", "unblock_ip"):
        try:
            clean_target = _validate_ip_target(clean_target)
        except ValueError as exc:
            return {"queued": False, "error": str(exc)}
    elif clean_type == "reload_nginx":
        clean_target = "nginx"

    sev = (severity or "HIGH").strip().upper()
    if sev not in ("HIGH", "MEDIUM", "LOW"):
        sev = "HIGH"

    action_id = create_pending_action(
        action_type=clean_type,
        target=clean_target,
        reason=(reason or "Suspicious activity detected").strip(),
        severity=sev,
        proposed_by=proposed_by,
        iteration=iteration,
    )

    if action_id is None:
        return {
            "queued": False,
            "note": f"A pending '{clean_type}' request for '{clean_target}' already exists.",
        }

    event_bus.emit(
        event_type="action_proposed",
        source=proposed_by,
        message=f"Approval needed (#{action_id}): {clean_type} -> {clean_target} ({sev})",
        level="warn",
        meta={"action_id": action_id, "action_type": clean_type, "target": clean_target},
    )

    telegram_notifier.notify_pending_action(
        action_id=action_id,
        action_type=clean_type,
        target=clean_target,
        severity=sev,
        reason=reason,
    )

    return {
        "queued": True,
        "action_id": action_id,
        "action_type": clean_type,
        "target": clean_target,
        "status": "pending",
    }


def approve_and_execute_action(action_id: int, decided_by: str) -> Dict[str, Any]:
    """Executes an approved whitelisted remediation action safely on the Ubuntu VPS."""
    action = get_action_by_id(action_id)
    if not action:
        raise ValueError(f"Action #{action_id} not found.")
    if action["status"] != "pending":
        raise ValueError(f"Action #{action_id} is already '{action['status']}'.")

    action_type = action["action_type"]
    target = action["target"]

    try:
        if action_type == "block_ip":
            safe_ip = _validate_ip_target(target)
            res = _run_privileged_cmd(["ufw", "insert", "1", "deny", "from", safe_ip, "to", "any"])
            output = (res.stdout + "\n" + res.stderr).strip()
            success = res.returncode == 0
        elif action_type == "unblock_ip":
            safe_ip = _validate_ip_target(target)
            res = _run_privileged_cmd(["ufw", "delete", "deny", "from", safe_ip, "to", "any"])
            output = (res.stdout + "\n" + res.stderr).strip()
            success = res.returncode == 0
        elif action_type == "reload_nginx":
            test_res = _run_privileged_cmd(["nginx", "-t"])
            if test_res.returncode != 0:
                output = f"nginx -t failed:\n{(test_res.stdout + test_res.stderr).strip()}"
                success = False
            else:
                rel_res = _run_privileged_cmd(["systemctl", "reload", "nginx"])
                output = (rel_res.stdout + "\n" + rel_res.stderr).strip() or "Nginx reloaded cleanly."
                success = rel_res.returncode == 0
        else:
            raise ValueError(f"Unsupported action_type: {action_type}")

        final_status = "executed" if success else "failed"
        update_action_decision(
            action_id=action_id,
            status=final_status,
            decided_by=decided_by,
            execution_output=output or ("Success" if success else "Command failed"),
        )
        event_bus.emit(
            event_type="action_decided",
            source="Remediation",
            message=f"Action #{action_id} ({action_type} -> {target}) approved by {decided_by}: {final_status}",
            level="success" if success else "error",
        )
        return {
            "action_id": action_id,
            "status": final_status,
            "output": output,
        }
    except Exception as exc:
        update_action_decision(
            action_id=action_id,
            status="failed",
            decided_by=decided_by,
            execution_output=str(exc),
        )
        event_bus.emit(
            event_type="action_decided",
            source="Remediation",
            message=f"Action #{action_id} execution failed: {exc}",
            level="error",
        )
        return {
            "action_id": action_id,
            "status": "failed",
            "output": str(exc),
        }


def reject_action(action_id: int, decided_by: str) -> Dict[str, Any]:
    action = get_action_by_id(action_id)
    if not action:
        raise ValueError(f"Action #{action_id} not found.")
    if action["status"] != "pending":
        raise ValueError(f"Action #{action_id} is already '{action['status']}'.")

    update_action_decision(
        action_id=action_id,
        status="rejected",
        decided_by=decided_by,
        execution_output="Rejected by administrator via dashboard.",
    )
    event_bus.emit(
        event_type="action_decided",
        source="Remediation",
        message=f"Action #{action_id} ({action['action_type']} -> {action['target']}) rejected by {decided_by}.",
        level="warn",
    )
    return {"action_id": action_id, "status": "rejected"}
