"""Safe Red Team Toolchain Wrappers (RT-5).

Provides strictly allowlisted, argument-sanitized, timeout-bounded CLI wrappers
for authorized security assessments on Docker-free Ubuntu VPS environments:
- Zero shell=True execution (argv list only)
- Strict shell-metacharacter rejection and per-tool flag allowlists/denylists
- Fail-closed target scope & SSRF/cloud-metadata guardrails
- Mandatory Human-in-the-Loop (HITL) approval gate for active scanners
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess  # nosec B404
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from event_bus import event_bus

MAX_OUTPUT_BYTES = 32768
_SHELL_META_RE = re.compile(r"[;&|`$()<>\r\n\x00]")
_HOST_RE = re.compile(r"^[a-zA-Z0-9._:\-\[\]]+$")

_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure IMDS & IPv4 link-local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified
    ipaddress.ip_network("::/128"),  # IPv6 unspecified
)


@dataclass(frozen=True)
class ToolProfile:
    name: str
    binary: str
    risk_tier: str  # passive | active
    requires_hitl_approval: bool
    max_timeout_seconds: int
    description: str
    base_args: Tuple[str, ...]
    allowed_flags: Tuple[str, ...]
    forbidden_flags: Tuple[str, ...]
    target_kind: str  # host | url | host_port


TOOL_PROFILES: Dict[str, ToolProfile] = {
    "dig_dns": ToolProfile(
        name="dig_dns",
        binary="dig",
        risk_tier="passive",
        requires_hitl_approval=False,
        max_timeout_seconds=10,
        description="Read-only DNS record lookup (A, AAAA, MX, TXT, NS, CAA).",
        base_args=("+noall", "+answer", "+time=3", "+tries=1"),
        allowed_flags=("+short", "A", "AAAA", "MX", "TXT", "NS", "CNAME", "CAA", "SOA"),
        forbidden_flags=("-f", "-b", "-k", "-y", "AXFR", "IXFR"),
        target_kind="host",
    ),
    "curl_headers": ToolProfile(
        name="curl_headers",
        binary="curl",
        risk_tier="passive",
        requires_hitl_approval=False,
        max_timeout_seconds=12,
        description="Read-only HTTP response header inspection (HEAD only).",
        base_args=("-sS", "-I", "--max-time", "8", "--connect-timeout", "4"),
        allowed_flags=("-L", "--max-redirs", "--http1.1", "--http2", "-k"),
        forbidden_flags=("-X", "--request", "-d", "--data", "--data-raw", "-F", "-T", "-o", "-O", "--config", "-K"),
        target_kind="url",
    ),
    "openssl_tls": ToolProfile(
        name="openssl_tls",
        binary="openssl",
        risk_tier="passive",
        requires_hitl_approval=False,
        max_timeout_seconds=12,
        description="Read-only TLS handshake and certificate metadata inspection.",
        base_args=("s_client", "-brief"),
        allowed_flags=("-tls1_2", "-tls1_3", "-showcerts"),
        forbidden_flags=("-key", "-cert", "-pass", "-CAfile", "-prexit"),
        target_kind="host_port",
    ),
    "nmap_safe": ToolProfile(
        name="nmap_safe",
        binary="nmap",
        risk_tier="active",
        requires_hitl_approval=True,
        max_timeout_seconds=45,
        description="Non-intrusive TCP connect port & light service discovery (HITL required).",
        base_args=("-sT", "-Pn", "-T2", "--open"),
        allowed_flags=("-p", "--top-ports", "-sV", "--version-light", "-T3"),
        forbidden_flags=("--script", "-sC", "-A", "-O", "-T4", "-T5", "-oN", "-oX", "-oG", "-oA", "-iL"),
        target_kind="host",
    ),
    "nuclei_safe": ToolProfile(
        name="nuclei_safe",
        binary="nuclei",
        risk_tier="active",
        requires_hitl_approval=True,
        max_timeout_seconds=60,
        description="Safe misconfiguration/exposure template scan with strict rate cap (HITL required).",
        base_args=("-silent", "-jsonl", "-rate-limit", "10", "-c", "5"),
        allowed_flags=("-tags", "-severity", "-t"),
        forbidden_flags=("-l", "-o", "-me", "-code", "-headless", "-system-resolvers", "-interactsh-url"),
        target_kind="url",
    ),
}


def _parse_env_list(var_name: str) -> List[str]:
    raw = os.getenv(var_name, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _is_blocked_ip(host: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return any(ip_obj in net for net in _BLOCKED_NETWORKS)


def _extract_host(target: str) -> str:
    raw = target.strip()
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        return (parsed.hostname or "").strip().lower()
    # Handle host:port for openssl_tls (IPv4/domain)
    if ":" in raw and not raw.startswith("[") and raw.count(":") == 1:
        return raw.split(":", 1)[0].strip().lower()
    return raw.strip("[]").lower()


def _host_matches_rule(host: str, rule: str) -> bool:
    host_l = host.strip().lower().strip("[]")
    rule_l = rule.strip().lower()
    if not rule_l:
        return False

    if "://" in rule_l:
        parsed_rule = urllib.parse.urlparse(rule_l)
        rule_l = (parsed_rule.hostname or "").lower()
    elif "/" in rule_l and not any(ch.isdigit() for ch in rule_l.split("/", 1)[1]):
        rule_l = rule_l.split("/", 1)[0]

    try:
        host_ip = ipaddress.ip_address(host_l)
        if "/" in rule_l:
            return host_ip in ipaddress.ip_network(rule_l, strict=False)
        return host_ip == ipaddress.ip_address(rule_l.strip("[]"))
    except ValueError:
        pass

    if rule_l.startswith("*."):
        suffix = rule_l[1:]
        return host_l.endswith(suffix) and len(host_l) > len(suffix)

    return host_l == rule_l


def authorize_tool_target(
    target: str,
    allowed_targets: Optional[Sequence[str]] = None,
    excluded_targets: Optional[Sequence[str]] = None,
) -> Tuple[bool, str, str]:
    """Fail-closed target authorization and SSRF/cloud-metadata guardrail."""
    if not isinstance(target, str) or not target.strip():
        return False, "Target must be a non-empty string.", ""

    cleaned = target.strip()
    if _SHELL_META_RE.search(cleaned):
        return False, "Target contains forbidden shell metacharacters.", ""

    host = _extract_host(cleaned)
    if not host or not _HOST_RE.match(host):
        return False, f"Invalid target host '{host}'.", ""

    if host in {"metadata.google.internal", "metadata"} or _is_blocked_ip(host):
        return False, f"Target host '{host}' is blocked by SSRF/cloud-metadata policy.", ""

    # Optional RT-1 scope_guard integration if installed
    try:
        import scope_guard  # type: ignore

        if hasattr(scope_guard, "check_target_in_scope"):
            decision = scope_guard.check_target_in_scope(cleaned)
            if isinstance(decision, dict) and not decision.get("allowed", False):
                return False, str(decision.get("reason", "Blocked by scope_guard.")), ""
    except ImportError:
        pass

    allowlist = list(allowed_targets) if allowed_targets is not None else _parse_env_list(
        "REDTEAM_ALLOWED_TARGETS"
    )
    denylist = list(excluded_targets) if excluded_targets is not None else _parse_env_list(
        "REDTEAM_EXCLUDED_TARGETS"
    )

    for deny_rule in denylist:
        if _host_matches_rule(host, deny_rule):
            return False, f"Target host '{host}' matches excluded rule '{deny_rule}'.", ""

    if not allowlist:
        return (
            False,
            "Fail-closed: no allowed targets configured (provide allowed_targets or REDTEAM_ALLOWED_TARGETS).",
            "",
        )

    if not any(_host_matches_rule(host, rule) for rule in allowlist):
        return False, f"Target host '{host}' is outside the authorized scope allowlist.", ""

    return True, "Authorized within scope.", host


def _validate_extra_args(profile: ToolProfile, extra_args: Sequence[str]) -> List[str]:
    """Validate optional arguments against shell metacharacters and tool flag policies."""
    sanitized: List[str] = []
    expect_value_for: Optional[str] = None
    flags_taking_value = {"--max-redirs", "-p", "--top-ports", "-tags", "-severity", "-t"}

    for raw_arg in extra_args:
        arg = str(raw_arg).strip()
        if not arg:
            continue
        if _SHELL_META_RE.search(arg):
            raise ValueError(f"Argument '{arg}' contains forbidden shell metacharacters.")

        if expect_value_for is not None:
            if arg.startswith("-"):
                raise ValueError(f"Flag '{expect_value_for}' requires a non-flag value.")
            if not re.match(r"^[a-zA-Z0-9._,/:\-]+$", arg):
                raise ValueError(f"Unsafe value '{arg}' for flag '{expect_value_for}'.")
            sanitized.append(arg)
            expect_value_for = None
            continue

        # Check forbidden flags (including --flag=value form)
        flag_head = arg.split("=", 1)[0]
        if flag_head in profile.forbidden_flags or arg in profile.forbidden_flags:
            raise ValueError(f"Flag '{flag_head}' is forbidden for tool '{profile.name}'.")

        if flag_head not in profile.allowed_flags:
            raise ValueError(
                f"Flag '{flag_head}' is not in the allowlist for tool '{profile.name}'."
            )

        if "=" in arg:
            val_part = arg.split("=", 1)[1]
            if not re.match(r"^[a-zA-Z0-9._,/:\-]+$", val_part):
                raise ValueError(f"Unsafe inline flag value in '{arg}'.")
            sanitized.append(arg)
        else:
            sanitized.append(arg)
            if arg in flags_taking_value:
                expect_value_for = arg

    if expect_value_for is not None:
        raise ValueError(f"Flag '{expect_value_for}' is missing its required value.")

    return sanitized


def build_safe_command(
    tool_name: str,
    target: str,
    extra_args: Optional[Sequence[str]] = None,
) -> Tuple[ToolProfile, List[str]]:
    """Build a validated, shell-free argv list for an allowlisted tool."""
    if tool_name not in TOOL_PROFILES:
        raise ValueError(
            f"Unknown tool '{tool_name}'. Allowed tools: {', '.join(sorted(TOOL_PROFILES))}."
        )

    profile = TOOL_PROFILES[tool_name]
    cleaned_target = target.strip()
    if _SHELL_META_RE.search(cleaned_target):
        raise ValueError("Target contains forbidden shell metacharacters.")

    if profile.target_kind == "url":
        parsed = urllib.parse.urlparse(cleaned_target)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Tool '{tool_name}' requires a valid http/https URL target.")
    elif profile.target_kind == "host_port":
        if ":" not in cleaned_target:
            cleaned_target = f"{cleaned_target}:443"
        host_part, port_part = cleaned_target.rsplit(":", 1)
        if not host_part or not port_part.isdigit() or not (1 <= int(port_part) <= 65535):
            raise ValueError(f"Tool '{tool_name}' requires a valid host:port target.")
    else:
        if "://" in cleaned_target or "/" in cleaned_target:
            raise ValueError(f"Tool '{tool_name}' requires a hostname or IP (not a URL).")

    sanitized_extra = _validate_extra_args(profile, extra_args or ())

    argv: List[str] = [profile.binary, *profile.base_args, *sanitized_extra]
    if tool_name == "openssl_tls":
        host_only = cleaned_target.rsplit(":", 1)[0]
        argv.extend(["-connect", cleaned_target, "-servername", host_only])
    elif tool_name == "nuclei_safe":
        argv.extend(["-u", cleaned_target])
    else:
        argv.append(cleaned_target)

    return profile, argv


def list_toolchain_profiles() -> List[Dict[str, Any]]:
    """Return all allowlisted tool profiles with live binary availability status."""
    items: List[Dict[str, Any]] = []
    for name in sorted(TOOL_PROFILES):
        prof = TOOL_PROFILES[name]
        binary_path = shutil.which(prof.binary)
        items.append(
            {
                "name": prof.name,
                "binary": prof.binary,
                "installed": binary_path is not None,
                "binary_path": binary_path,
                "risk_tier": prof.risk_tier,
                "requires_hitl_approval": prof.requires_hitl_approval,
                "max_timeout_seconds": prof.max_timeout_seconds,
                "description": prof.description,
                "allowed_flags": list(prof.allowed_flags),
                "target_kind": prof.target_kind,
            }
        )
    return items


@dataclass
class ToolExecutionResult:
    tool_name: str
    target: str
    risk_tier: str
    status: str  # COMPLETED | BLOCKED | APPROVAL_REQUIRED | UNAVAILABLE | TIMEOUT | ERROR
    command: List[str] = field(default_factory=list)
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    truncated: bool = False
    summary: str = ""
    approval_ref: Optional[str] = None
    executed_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def run_redteam_tool(
    tool_name: str,
    target: str,
    *,
    extra_args: Optional[Sequence[str]] = None,
    allowed_targets: Optional[Sequence[str]] = None,
    excluded_targets: Optional[Sequence[str]] = None,
    timeout_seconds: Optional[int] = None,
    approved: bool = False,
    approval_ref: Optional[str] = None,
) -> ToolExecutionResult:
    """Safely execute an allowlisted Red Team CLI wrapper with guardrails and HITL."""
    profile, argv = build_safe_command(tool_name, target, extra_args=extra_args)

    allowed, reason, _ = authorize_tool_target(
        target,
        allowed_targets=allowed_targets,
        excluded_targets=excluded_targets,
    )
    if not allowed:
        event_bus.emit(
            event_type="toolchain_blocked",
            source="RedTeamToolchain",
            message=f"Tool '{tool_name}' blocked for target '{target}': {reason}",
            level="warning",
            meta={"tool_name": tool_name, "target": target},
        )
        return ToolExecutionResult(
            tool_name=tool_name,
            target=target,
            risk_tier=profile.risk_tier,
            status="BLOCKED",
            command=argv,
            summary=reason,
        )

    # Mandatory HITL approval gate for active scanners
    if profile.requires_hitl_approval and (not approved or not (approval_ref or "").strip()):
        msg = (
            f"Active tool '{tool_name}' requires Human-in-the-Loop approval "
            "(approved=True and non-empty approval_ref)."
        )
        event_bus.emit(
            event_type="toolchain_approval_required",
            source="RedTeamToolchain",
            message=msg,
            level="warning",
            meta={"tool_name": tool_name, "target": target},
        )
        return ToolExecutionResult(
            tool_name=tool_name,
            target=target,
            risk_tier=profile.risk_tier,
            status="APPROVAL_REQUIRED",
            command=argv,
            summary=msg,
        )

    if shutil.which(profile.binary) is None:
        return ToolExecutionResult(
            tool_name=tool_name,
            target=target,
            risk_tier=profile.risk_tier,
            status="UNAVAILABLE",
            command=argv,
            summary=f"Binary '{profile.binary}' is not installed on this host.",
        )

    bounded_timeout = (
        max(1, min(int(timeout_seconds), profile.max_timeout_seconds))
        if timeout_seconds is not None
        else profile.max_timeout_seconds
    )

    started = time.monotonic()
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            argv,
            input=b"" if tool_name == "openssl_tls" else None,
            capture_output=True,
            timeout=bounded_timeout,
            shell=False,
            check=False,
        )
        elapsed_ms = int((time.monotonic() - started) * 1000)
        raw_out = proc.stdout or b""
        raw_err = proc.stderr or b""
        truncated = len(raw_out) > MAX_OUTPUT_BYTES or len(raw_err) > MAX_OUTPUT_BYTES

        out_text = raw_out[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
        err_text = raw_err[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")

        status = "COMPLETED" if proc.returncode == 0 else "ERROR"
        summary = f"Executed '{tool_name}' (exit={proc.returncode}, {elapsed_ms}ms)."
        event_bus.emit(
            event_type="toolchain_executed",
            source="RedTeamToolchain",
            message=summary,
            level="info" if status == "COMPLETED" else "warning",
            meta={"tool_name": tool_name, "status": status, "exit_code": proc.returncode},
        )
        return ToolExecutionResult(
            tool_name=tool_name,
            target=target,
            risk_tier=profile.risk_tier,
            status=status,
            command=argv,
            exit_code=proc.returncode,
            stdout=out_text,
            stderr=err_text,
            duration_ms=elapsed_ms,
            truncated=truncated,
            summary=summary,
            approval_ref=approval_ref,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return ToolExecutionResult(
            tool_name=tool_name,
            target=target,
            risk_tier=profile.risk_tier,
            status="TIMEOUT",
            command=argv,
            duration_ms=elapsed_ms,
            summary=f"Tool '{tool_name}' timed out after {bounded_timeout}s.",
            approval_ref=approval_ref,
        )
