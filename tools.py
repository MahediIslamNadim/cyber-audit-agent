import os
import re
import subprocess
from pathlib import Path
from typing import Dict, Any, List
from database import get_regex_patterns
from rule_engine import rule_engine
from action_executor import propose_high_risk_action
from threat_intel import check_dependency_cves, check_ip_reputation
from tool_installer import (
    ensure_tool_installed,
    run_security_tool,
    list_available_tools,
)
from agents.security_guardrails import (
    isolate_untrusted_content,
    sanitize_http_headers,
    validate_tool_arguments,
)

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".php", ".html", ".sql",
    ".json", ".yml", ".yaml", ".conf", ".sh", ".env"
}
MAX_FILE_CHARS = 10000

SECRET_PATTERNS = [
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}"),
    ("Generic API Key", r"(?i)(api_key|apikey|secret_key|access_token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]"),
    ("Private Key Block", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("Hardcoded Password", r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
]


def _safe_base_dir() -> Path:
    return Path(os.getenv("TARGET_AUDIT_DIR") or "./sample_code").resolve()


def list_audit_files() -> Dict[str, Any]:
    """List source code and config files inside the authorized TARGET_AUDIT_DIR."""
    base = _safe_base_dir()
    if not base.exists():
        return {"directory": str(base), "files": [], "note": "Target directory does not exist yet."}

    files: List[str] = []
    for p in sorted(base.rglob("*")):
        if (
            p.is_file()
            and p.suffix.lower() in SUPPORTED_EXTENSIONS
            and "venv" not in p.parts
            and ".git" not in p.parts
            and "__pycache__" not in p.parts
        ):
            files.append(str(p.relative_to(base)))
            if len(files) >= 50:
                break

    return {"directory": str(base), "total_listed": len(files), "files": files}


def read_code_file(relative_path: str) -> Dict[str, Any]:
    """Safely read a source code file inside TARGET_AUDIT_DIR with path traversal and prompt-injection isolation."""
    ok, reason = validate_tool_arguments("read_code_file", {"relative_path": relative_path})
    if not ok:
        return {"error": f"Access denied: {reason}", "blocked_by": "security_guardrails"}

    base = _safe_base_dir()
    target = (base / relative_path).resolve()

    if not target.is_relative_to(base):
        return {"error": "Access denied: path outside TARGET_AUDIT_DIR."}
    if not target.exists() or not target.is_file():
        return {"error": f"File not found: {relative_path}"}

    content = target.read_text(encoding="utf-8", errors="ignore")
    truncated = len(content) > MAX_FILE_CHARS
    clipped = content[:MAX_FILE_CHARS]
    isolation = isolate_untrusted_content(
        clipped,
        source_label=relative_path,
        source_type="source_code",
        max_chars=MAX_FILE_CHARS,
    )
    return {
        "file": relative_path,
        "truncated": truncated,
        "content": clipped,
        "isolated_content": isolation["isolated_content"],
        "prompt_injection_detected": isolation["prompt_injection_detected"],
        "injection_risk": isolation["injection_risk"],
        "injection_signals": isolation["injection_signals"],
    }


def scan_file_for_secrets(relative_path: str) -> Dict[str, Any]:
    """Run defensive regex checks for accidentally hardcoded secrets or credentials."""
    file_data = read_code_file(relative_path)
    if "error" in file_data:
        return file_data

    content = file_data["content"]
    matches = []
    for label, pattern in SECRET_PATTERNS:
        for m in re.finditer(pattern, content):
            line_num = content[:m.start()].count("\n") + 1
            matches.append({"type": label, "line": line_num})

    return {"file": relative_path, "secret_matches": matches, "count": len(matches)}


def scan_with_learned_patterns(relative_path: str) -> Dict[str, Any]:
    """Scan a file using bug regex signatures learned by PatternLearnerAgent from prior cycles."""
    file_data = read_code_file(relative_path)
    if "error" in file_data:
        return file_data

    learned = get_regex_patterns()
    if not learned:
        return {"file": relative_path, "matches": [], "note": "No learned regex patterns stored yet."}

    content = file_data["content"]
    matches = []
    for item in learned:
        sig = item.get("regex_signature", "")
        if not sig:
            continue
        try:
            compiled = re.compile(sig, re.MULTILINE)
            for m in compiled.finditer(content):
                line_num = content[:m.start()].count("\n") + 1
                matches.append(
                    {
                        "pattern_name": item["pattern_name"],
                        "category": item["category"],
                        "severity": item["severity"],
                        "line": line_num,
                    }
                )
                if len(matches) >= 30:
                    break
        except re.error:
            continue

    return {
        "file": relative_path,
        "patterns_checked": len(learned),
        "matches": matches,
        "count": len(matches),
    }


def scan_with_yaml_rules(relative_path: str) -> Dict[str, Any]:
    """Scan a code file against all active custom YAML security rules in RULES_DIR."""
    file_data = read_code_file(relative_path)
    if "error" in file_data:
        return file_data
    return rule_engine.scan_code_content(relative_path, file_data["content"])


def list_custom_rules() -> Dict[str, Any]:
    """List active custom YAML security rules loaded by the Rule Engine."""
    rules = rule_engine.list_rules_public()
    return {
        "total_rules": len(rules),
        "rules": [
            {
                "id": r["id"],
                "name": r["name"],
                "severity": r["severity"],
                "target_type": r["target_type"],
                "enabled": r["enabled"],
            }
            for r in rules
        ],
    }


def check_server_logs(log_type: str = "auth", lines: int = 40) -> Dict[str, Any]:
    """Read the last N lines of whitelisted Ubuntu server logs with prompt-injection isolation."""
    ok, reason = validate_tool_arguments(
        "check_server_logs",
        {"log_type": log_type, "lines": lines},
    )
    if not ok:
        return {"error": reason, "blocked_by": "security_guardrails"}

    allowed_logs = {
        "auth": "/var/log/auth.log",
        "nginx_error": "/var/log/nginx/error.log",
        "nginx_access": "/var/log/nginx/access.log",
    }
    log_path = allowed_logs.get(log_type)
    if not log_path:
        return {"error": f"Unsupported log_type '{log_type}'. Use: auth, nginx_error, nginx_access."}

    safe_lines = max(5, min(int(lines), 100))
    path_obj = Path(log_path)
    if not path_obj.exists():
        return {"log_type": log_type, "note": f"{log_path} not found on this machine."}

    try:
        with path_obj.open("r", encoding="utf-8", errors="ignore") as f:
            all_lines = f.readlines()
        tail = "".join(all_lines[-safe_lines:])
        isolation = isolate_untrusted_content(
            tail,
            source_label=log_path,
            source_type="server_log",
            max_chars=MAX_FILE_CHARS,
        )
        return {
            "log_type": log_type,
            "path": log_path,
            "lines_returned": min(len(all_lines), safe_lines),
            "content": tail,
            "isolated_content": isolation["isolated_content"],
            "prompt_injection_detected": isolation["prompt_injection_detected"],
            "injection_risk": isolation["injection_risk"],
            "injection_signals": isolation["injection_signals"],
        }
    except PermissionError:
        return {"log_type": log_type, "error": f"Permission denied reading {log_path}. Add user to 'adm' group."}


def inspect_http_headers_safe(headers: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize untrusted HTTP headers and flag indirect prompt-injection attempts."""
    return sanitize_http_headers(headers)


def scan_logs_with_yaml_rules(log_type: str = "auth", lines: int = 80) -> Dict[str, Any]:
    """Scan recent Ubuntu server logs against all active YAML log-detection rules."""
    log_data = check_server_logs(log_type=log_type, lines=lines)
    if "error" in log_data or "content" not in log_data:
        return log_data
    result = rule_engine.scan_log_content(log_type, log_data["content"])
    if log_data.get("prompt_injection_detected"):
        result["prompt_injection_detected"] = True
        result["injection_signals"] = log_data.get("injection_signals", [])
    return result


def check_open_ports() -> Dict[str, Any]:
    """Inspect listening TCP/UDP sockets on the local VPS using ss -tuln (auto-installs iproute2 if missing)."""
    return run_security_tool("ss", ["-tuln"])


def check_top_processes() -> Dict[str, Any]:
    """Inspect top CPU-consuming processes on the VPS (read-only)."""
    try:
        res = subprocess.run(
            ["ps", "-eo", "pid,user,%cpu,%mem,comm", "--sort=-%cpu"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        lines = (res.stdout or "").splitlines()[:12]
        return {"command": "ps top CPU", "output": "\n".join(lines)}
    except Exception as exc:
        return {"error": f"Could not inspect processes: {exc}"}


def propose_remediation_action(
    action_type: str,
    target: str,
    reason: str,
    severity: str = "HIGH",
) -> Dict[str, Any]:
    """
    Propose a high-risk defensive remediation action for Human-in-the-Loop approval.
    Allowed action_type: 'block_ip', 'reload_nginx', 'kill_process'.
    """
    ok, err = validate_tool_arguments(
        "propose_remediation_action",
        {"action_type": action_type, "target": target, "reason": reason},
    )
    if not ok:
        return {"error": f"Blocked by security guardrails: {err}", "blocked_by": "security_guardrails"}

    return propose_high_risk_action(
        action_type=action_type,
        target=target,
        reason=reason,
        severity=severity,
        agent_name="ServerMonitorAgent",
    )


# Scoped tool registries per specialized agent
CODE_AUDIT_TOOLS = [
    list_audit_files,
    read_code_file,
    scan_with_yaml_rules,
    scan_file_for_secrets,
    scan_with_learned_patterns,
    list_custom_rules,
    list_available_tools,
    ensure_tool_installed,
    run_security_tool,
]

SERVER_MONITOR_TOOLS = [
    check_server_logs,
    scan_logs_with_yaml_rules,
    inspect_http_headers_safe,
    check_open_ports,
    check_top_processes,
    propose_remediation_action,
    list_custom_rules,
    list_available_tools,
    ensure_tool_installed,
    run_security_tool,
]

THREAT_INTEL_TOOLS = [
    check_dependency_cves,
    check_ip_reputation,
    scan_logs_with_yaml_rules,
]

AGENT_TOOLS = list({fn.__name__: fn for fn in (CODE_AUDIT_TOOLS + SERVER_MONITOR_TOOLS + THREAT_INTEL_TOOLS)}.values())
TOOL_MAP = {fn.__name__: fn for fn in AGENT_TOOLS}
