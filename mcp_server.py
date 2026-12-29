"""Production-Grade Remote MCP Server (Streamable HTTP / JSON-RPC 2.0).

Implements the Model Context Protocol (MCP 2025-03-26) over POST /mcp so
external AI clients such as Gemini Chat (Custom Connectors) and Gemini CLI
can securely inspect cyber-audit-agent telemetry, read live resources, use
built-in security briefing prompts, control the orchestrator, triage issues,
and propose Human-in-the-Loop (HITL) remediation actions without ever
auto-executing destructive commands.
"""

from __future__ import annotations

import hmac
import json
import os
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from fastapi import HTTPException, Request, status

import auth
from action_executor import propose_high_risk_action
from database import (
    get_bug_issue_counts,
    get_bug_issues,
    get_learned_patterns,
    get_pending_actions,
    get_recent_findings,
    update_bug_issue_status,
)
from llm_router import llm_router
from rule_engine import rule_engine

MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_SERVER_NAME = "cyber-audit-agent-mcp"
MCP_SERVER_VERSION = "1.1.0"
DEFAULT_MCP_RATE_LIMIT_PER_MIN = 60

_rate_lock = threading.Lock()
_rate_buckets: Dict[str, Deque[float]] = {}


def reset_mcp_rate_limits() -> None:
    """Clear in-memory rate-limit buckets (used by tests and admin resets)."""
    with _rate_lock:
        _rate_buckets.clear()


def check_mcp_rate_limit(client_ip: str) -> Tuple[bool, int]:
    """Sliding 60-second per-IP rate limiter for /mcp requests."""
    raw_limit = (os.getenv("MCP_RATE_LIMIT_PER_MIN") or "").strip()
    try:
        limit = int(raw_limit) if raw_limit else DEFAULT_MCP_RATE_LIMIT_PER_MIN
    except ValueError:
        limit = DEFAULT_MCP_RATE_LIMIT_PER_MIN
    limit = max(1, min(limit, 1000))

    now = time.monotonic()
    window_start = now - 60.0
    key = client_ip or "unknown"

    with _rate_lock:
        bucket = _rate_buckets.setdefault(key, deque())
        while bucket and bucket[0] < window_start:
            bucket.popleft()
        if len(bucket) >= limit:
            retry_after = max(1, int(60.0 - (now - bucket[0])) + 1)
            return False, retry_after
        bucket.append(now)
        return True, 0


MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "get_platform_status",
        "description": (
            "Get live cyber-audit-agent telemetry including orchestrator state, "
            "agent statuses, iteration count, LLM router health, issue counts, "
            "and pending Human-in-the-Loop (HITL) action count."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Platform Status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "list_security_issues",
        "description": (
            "List deduplicated security findings/issues discovered by the audit "
            "agents, optionally filtered by status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status_filter": {
                    "type": "string",
                    "enum": ["open", "false_positive", "resolved"],
                    "description": "Filter issues by triage status.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 25,
                    "description": "Maximum number of issues to return.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "List Security Issues",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "list_recent_findings",
        "description": "List recent multi-agent audit cycle reports.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "default": 10,
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "List Recent Findings",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "list_learned_patterns",
        "description": "List recurring vulnerability patterns learned across audit cycles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 25,
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "List Learned Patterns",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "list_detection_rules",
        "description": "List active YAML security detection rules loaded in the rule engine.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "title": "List Detection Rules",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "list_pending_actions",
        "description": "List Human-in-the-Loop (HITL) high-risk actions awaiting admin approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "default": 20,
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "List Pending HITL Actions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "update_issue_status",
        "description": (
            "Update the triage status of a specific security issue by ID "
            "(open, false_positive, or resolved)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "issue_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Numeric issue ID from list_security_issues.",
                },
                "status": {
                    "type": "string",
                    "enum": ["open", "false_positive", "resolved"],
                    "description": "Target triage status.",
                },
            },
            "required": ["issue_id", "status"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Update Issue Status",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "control_orchestrator",
        "description": (
            "Start, pause, or stop the continuous multi-agent audit loop on the VPS."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "enum": ["start", "pause", "stop"],
                    "description": "Lifecycle command for MultiAgentOrchestrator.",
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Control Audit Orchestrator",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "propose_remediation_action",
        "description": (
            "Queue a high-risk remediation action for Human-in-the-Loop (HITL) admin "
            "approval. Never executes commands automatically."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_type": {
                    "type": "string",
                    "description": "Allowlisted action type (e.g., block_ip, restart_service).",
                },
                "target": {
                    "type": "string",
                    "description": "Target IP, service, or resource identifier.",
                },
                "reason": {
                    "type": "string",
                    "description": "Clear security justification for the proposed action.",
                },
                "severity": {
                    "type": "string",
                    "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                    "default": "HIGH",
                },
            },
            "required": ["action_type", "target", "reason"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Propose HITL Remediation Action",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
]

MCP_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "cyberaudit://status",
        "name": "Live Platform Status",
        "description": "Real-time orchestrator, LLM router, and issue count snapshot.",
        "mimeType": "application/json",
    },
    {
        "uri": "cyberaudit://issues/open",
        "name": "Open Security Issues",
        "description": "Deduplicated open security issues from the audit database.",
        "mimeType": "application/json",
    },
    {
        "uri": "cyberaudit://rules",
        "name": "Active YAML Detection Rules",
        "description": "All active YAML security rules loaded in rule_engine.",
        "mimeType": "application/json",
    },
]

MCP_PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "daily_security_briefing",
        "description": (
            "Generate an executive daily security briefing from live platform "
            "status, open issues, and pending HITL actions."
        ),
        "arguments": [],
    },
    {
        "name": "triage_high_severity_issues",
        "description": (
            "Review open CRITICAL and HIGH findings and recommend prioritized "
            "remediation steps for the Ubuntu VPS."
        ),
        "arguments": [
            {
                "name": "focus_area",
                "description": "Optional focus area (e.g., nginx, auth, code, llm).",
                "required": False,
            }
        ],
    },
]


def verify_mcp_auth(request: Request) -> Dict[str, Any]:
    """Authenticate an MCP client using MCP_API_KEY (constant-time) or JWT."""
    configured_key = (os.getenv("MCP_API_KEY") or "").strip()
    auth_header = (request.headers.get("authorization") or "").strip()
    api_key_header = (request.headers.get("x-mcp-api-key") or "").strip()

    bearer_token = ""
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()

    if configured_key:
        candidate = api_key_header or bearer_token
        if candidate and hmac.compare_digest(candidate, configured_key):
            return {"username": "mcp_client", "role": "mcp_api_key"}

    user = auth.get_optional_user(request)
    if user:
        return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid MCP_API_KEY or Bearer JWT is required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _jsonrpc_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _jsonrpc_result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def _bounded_limit(raw: Any, default: int, maximum: int) -> int:
    if raw is None:
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("limit must be an integer.") from exc
    return max(1, min(val, maximum))


def _build_status_payload(orchestrator: Any) -> Dict[str, Any]:
    actions = get_pending_actions(limit=20)
    pending_count = sum(1 for a in actions if a.get("status") == "pending")
    return {
        "orchestrator_state": getattr(orchestrator, "state", "unknown"),
        "activity": getattr(orchestrator, "current_activity", ""),
        "iterations": getattr(orchestrator, "iteration", 0),
        "last_run_at": getattr(orchestrator, "last_run_at", None),
        "agents": getattr(orchestrator, "agent_statuses", {}),
        "llm": llm_router.get_status(),
        "issue_counts": get_bug_issue_counts(),
        "pending_actions_count": pending_count,
    }


def _execute_tool(
    name: str,
    arguments: Dict[str, Any],
    orchestrator: Any,
    actor: str,
) -> Dict[str, Any]:
    if name == "get_platform_status":
        return _build_status_payload(orchestrator)

    if name == "list_security_issues":
        status_filter = arguments.get("status_filter")
        if status_filter is not None and status_filter not in ("open", "false_positive", "resolved"):
            raise ValueError("status_filter must be one of: open, false_positive, resolved.")
        limit = _bounded_limit(arguments.get("limit"), default=25, maximum=100)
        issues = get_bug_issues(status_filter=status_filter, limit=limit)
        return {
            "counts": get_bug_issue_counts(),
            "returned": len(issues),
            "issues": issues,
        }

    if name == "list_recent_findings":
        limit = _bounded_limit(arguments.get("limit"), default=10, maximum=50)
        findings = get_recent_findings(limit=limit)
        return {"returned": len(findings), "findings": findings}

    if name == "list_learned_patterns":
        limit = _bounded_limit(arguments.get("limit"), default=25, maximum=100)
        patterns = get_learned_patterns(limit=limit)
        return {"returned": len(patterns), "patterns": patterns}

    if name == "list_detection_rules":
        rules = rule_engine.list_rules_public()
        return {"total": len(rules), "rules": rules}

    if name == "list_pending_actions":
        limit = _bounded_limit(arguments.get("limit"), default=20, maximum=50)
        actions = get_pending_actions(limit=limit)
        pending_count = sum(1 for a in actions if a.get("status") == "pending")
        return {"pending_count": pending_count, "actions": actions}

    if name == "update_issue_status":
        raw_id = arguments.get("issue_id")
        new_status = str(arguments.get("status", "")).strip()
        try:
            issue_id = int(raw_id)
        except (TypeError, ValueError) as exc:
            raise ValueError("issue_id must be a positive integer.") from exc
        if issue_id < 1:
            raise ValueError("issue_id must be a positive integer.")
        if new_status not in ("open", "false_positive", "resolved"):
            raise ValueError("status must be one of: open, false_positive, resolved.")
        updated = update_bug_issue_status(issue_id, new_status, f"MCP({actor})")
        if not updated:
            return {"ok": False, "error": f"Issue #{issue_id} not found."}
        return {"ok": True, "issue_id": issue_id, "status": new_status}

    if name == "control_orchestrator":
        command = str(arguments.get("command", "")).strip().lower()
        if command not in ("start", "pause", "stop"):
            raise ValueError("command must be one of: start, pause, stop.")
        action = getattr(orchestrator, command)()
        return {
            "ok": True,
            "action": action,
            "state": getattr(orchestrator, "state", "unknown"),
            "iterations": getattr(orchestrator, "iteration", 0),
        }

    if name == "propose_remediation_action":
        action_type = str(arguments.get("action_type", "")).strip()
        target = str(arguments.get("target", "")).strip()
        reason = str(arguments.get("reason", "")).strip()
        severity = str(arguments.get("severity", "HIGH")).strip().upper() or "HIGH"
        if not action_type or not target or not reason:
            raise ValueError("action_type, target, and reason are required.")
        return propose_high_risk_action(
            action_type=action_type,
            target=target,
            reason=reason,
            severity=severity,
            agent_name=f"MCP({actor})",
        )

    raise KeyError(f"Unknown MCP tool: {name}")


def _read_resource(uri: str, orchestrator: Any) -> Dict[str, Any]:
    if uri == "cyberaudit://status":
        payload = _build_status_payload(orchestrator)
    elif uri == "cyberaudit://issues/open":
        issues = get_bug_issues(status_filter="open", limit=50)
        payload = {"counts": get_bug_issue_counts(), "issues": issues}
    elif uri == "cyberaudit://rules":
        rules = rule_engine.list_rules_public()
        payload = {"total": len(rules), "rules": rules}
    else:
        raise KeyError(f"Unknown resource URI: {uri}")

    return {
        "contents": [
            {
                "uri": uri,
                "mimeType": "application/json",
                "text": json.dumps(payload, ensure_ascii=False),
            }
        ]
    }


def _get_prompt(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "daily_security_briefing":
        return {
            "description": "Executive daily security briefing workflow.",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": (
                            "Call get_platform_status, list_security_issues (status_filter='open'), "
                            "and list_pending_actions, then produce a concise executive security "
                            "briefing highlighting CRITICAL/HIGH risks and next recommended actions."
                        ),
                    },
                }
            ],
        }
    if name == "triage_high_severity_issues":
        focus = str(arguments.get("focus_area", "")).strip()
        focus_clause = f" Focus specifically on '{focus}'." if focus else ""
        return {
            "description": "Prioritized triage workflow for high-severity findings.",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": (
                            "Call list_security_issues (status_filter='open') and list_learned_patterns. "
                            "Rank the highest-risk vulnerabilities with safe remediation guidance."
                            f"{focus_clause}"
                        ),
                    },
                }
            ],
        }
    raise KeyError(f"Unknown MCP prompt: {name}")


def handle_mcp_request(
    payload: Any,
    orchestrator: Any,
    actor: str = "mcp_client",
) -> Optional[Dict[str, Any]]:
    """Process a single MCP JSON-RPC 2.0 request. Returns None for notifications."""
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

    method = payload.get("method")
    req_id = payload.get("id")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

    if not isinstance(method, str) or not method:
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method.")

    if method.startswith("notifications/") and req_id is None:
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": MCP_SERVER_NAME,
                    "version": MCP_SERVER_VERSION,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": MCP_TOOLS})

    if method == "tools/call":
        tool_name = params.get("name")
        raw_args = params.get("arguments")
        args = raw_args if isinstance(raw_args, dict) else {}
        if not isinstance(tool_name, str) or not tool_name.strip():
            return _jsonrpc_error(req_id, -32602, "Invalid params: tool 'name' is required.")
        try:
            data = _execute_tool(tool_name.strip(), args, orchestrator=orchestrator, actor=actor)
        except (KeyError, ValueError) as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
        except Exception as exc:
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": f"Tool execution error: {type(exc).__name__}"}],
                    "isError": True,
                },
            )
        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                "isError": False,
            },
        )

    if method == "resources/list":
        return _jsonrpc_result(req_id, {"resources": MCP_RESOURCES})

    if method == "resources/read":
        uri = str(params.get("uri", "")).strip()
        if not uri:
            return _jsonrpc_error(req_id, -32602, "Invalid params: resource 'uri' is required.")
        try:
            res_data = _read_resource(uri, orchestrator=orchestrator)
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
        return _jsonrpc_result(req_id, res_data)

    if method == "prompts/list":
        return _jsonrpc_result(req_id, {"prompts": MCP_PROMPTS})

    if method == "prompts/get":
        prompt_name = str(params.get("name", "")).strip()
        raw_args = params.get("arguments")
        args = raw_args if isinstance(raw_args, dict) else {}
        if not prompt_name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: prompt 'name' is required.")
        try:
            prompt_data = _get_prompt(prompt_name, args)
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
        return _jsonrpc_result(req_id, prompt_data)

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def get_mcp_server_metadata() -> Dict[str, Any]:
    """Return discovery metadata for GET /mcp health & integration checks."""
    return {
        "server": MCP_SERVER_NAME,
        "version": MCP_SERVER_VERSION,
        "protocol_version": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "tools_count": len(MCP_TOOLS),
        "resources_count": len(MCP_RESOURCES),
        "prompts_count": len(MCP_PROMPTS),
        "tools": [t["name"] for t in MCP_TOOLS],
    }
