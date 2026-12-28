import os
import json
import asyncio
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional
from pydantic import BaseModel
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from dotenv import load_dotenv
from database import (
    init_db,
    get_recent_findings,
    get_bug_issues,
    get_bug_issue_counts,
    update_bug_issue_status,
    get_learned_patterns,
    get_recent_auth_logs,
    get_pending_actions,
    log_auth_event,
    update_user_password,
)
from auth import (
    COOKIE_NAME,
    authenticate_user,
    bootstrap_admin_user,
    check_copilot_rate_limit,
    check_login_rate_limit,
    check_ws_connect_rate_limit,
    check_ws_message_rate_limit,
    clear_failed_logins,
    create_access_token,
    extract_token_from_request,
    get_client_ip,
    get_jwt_expire_minutes,
    get_optional_user,
    get_websocket_client_ip,
    hash_password,
    is_cookie_secure,
    record_failed_login,
    require_auth,
    revoke_token,
    revoke_user_tokens,
    rotate_access_token,
    verify_password,
    verify_websocket_auth,
)
from config_manager import get_safe_config, save_config_updates
from daily_scheduler import daily_scheduler, check_for_code_updates, apply_code_update
from event_bus import event_bus
from llm_router import llm_router
from rule_engine import rule_engine
from sarif_export import build_sarif_report
from notifications import telegram_notifier
from action_executor import (
    approve_and_execute_action,
    reject_pending_action,
    propose_high_risk_action,
)
from agents.orchestrator import MultiAgentOrchestrator

load_dotenv()
orchestrator = MultiAgentOrchestrator()

MAX_COPILOT_MESSAGE_CHARS = 4000
MAX_WS_MESSAGE_BYTES = 1024

SECURITY_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "font-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)

COPILOT_SYSTEM_PROMPT = """You are the Interactive Security Copilot for the Cybersecurity Multi-Agent Audit Platform.
You have real-time visibility into the platform's deduplicated issues, learned bug patterns, recent audit reports, and server status.
Answer the administrator's question concisely, accurately, and defensively based on the provided live telemetry.
If recommending code or VPS fixes, give exact, safe, copy-paste-ready commands or patches.
"""


class LoginPayload(BaseModel):
    username: str
    password: str


class ChangePasswordPayload(BaseModel):
    current_password: str
    new_password: str


class CustomRulePayload(BaseModel):
    id: str
    name: str
    category: str = "Custom"
    severity: str = "MEDIUM"
    target_type: str = "code"
    extensions: Optional[List[str]] = None
    patterns: List[str]
    description: str = ""
    remediation: str = ""
    filename: str = "custom_rules.yaml"


class ProposeActionPayload(BaseModel):
    action_type: str
    target: str
    reason: str
    severity: str = "HIGH"


class IssueStatusPayload(BaseModel):
    status: str  # open | false_positive | resolved


class CopilotChatPayload(BaseModel):
    message: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    bootstrap_admin_user()
    event_bus.set_loop(asyncio.get_running_loop())
    rule_engine.reload()
    daily_scheduler.start()
    if os.getenv("AUTO_START", "true").lower() == "true" and llm_router.get_active_chain():
        orchestrator.start()
    yield
    daily_scheduler.stop()
    orchestrator.stop()


app = FastAPI(title="Cybersecurity Multi-Agent Audit Platform", lifespan=lifespan)
templates = Jinja2Templates(directory="templates")


def _set_auth_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_cookie_secure(),
        max_age=get_jwt_expire_minutes() * 60,
        path="/",
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    response.headers.setdefault("Content-Security-Policy", SECURITY_CSP_POLICY)

    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if request.url.scheme == "https" or forwarded_proto == "https" or is_cookie_secure():
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    return response


# --- Public Health Check (for Uptime Monitors / Nginx / systemd) ---

@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "orchestrator_state": orchestrator.state,
        "iterations": orchestrator.iteration,
        "llm_providers_ready": len(llm_router.get_active_chain()),
    }


# --- Web Pages ---

@app.get("/login")
async def login_page(request: Request):
    if get_optional_user(request):
        return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(request=request, name="login.html")


@app.get("/")
async def dashboard(request: Request):
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(request=request, name="index.html", context={"user": user})


@app.get("/setup")
async def setup_page(request: Request):
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(request=request, name="setup.html", context={"user": user})


# --- Authentication Endpoints ---

@app.post("/api/auth/login")
async def api_login(payload: LoginPayload, request: Request, response: Response):
    client_ip = get_client_ip(request)
    allowed, retry_after = check_login_rate_limit(client_ip)
    if not allowed:
        log_auth_event(payload.username, "login", client_ip, "rate_limited")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    user = authenticate_user(payload.username, payload.password)
    if not user:
        record_failed_login(client_ip)
        log_auth_event(payload.username, "login", client_ip, "failed")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    clear_failed_logins(client_ip)
    token = create_access_token(username=user["username"], role=user["role"])
    _set_auth_cookie(response, token)
    log_auth_event(user["username"], "login", client_ip, "success")
    return {
        "status": "authenticated",
        "username": user["username"],
        "role": user["role"],
        "access_token": token,
        "token_type": "bearer",
    }


@app.post("/api/auth/refresh")
async def api_refresh_token(request: Request, response: Response):
    token = extract_token_from_request(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    rotated = rotate_access_token(token)
    if not rotated:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is invalid, expired, or revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    new_token, user = rotated
    _set_auth_cookie(response, new_token)
    log_auth_event(user["username"], "token_refresh", get_client_ip(request), "success")
    return {
        "status": "refreshed",
        "username": user["username"],
        "role": user["role"],
        "access_token": new_token,
        "token_type": "bearer",
    }


@app.post("/api/auth/logout")
async def api_logout(request: Request, response: Response):
    token = extract_token_from_request(request)
    user = get_optional_user(request)
    if token:
        revoke_token(token)
    if user:
        log_auth_event(user["username"], "logout", get_client_ip(request), "success")
    response.delete_cookie(key=COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@app.get("/api/auth/me")
async def api_me(user: dict = Depends(require_auth)):
    return user


@app.post("/api/auth/change-password")
async def api_change_password(
    payload: ChangePasswordPayload,
    request: Request,
    response: Response,
    user: dict = Depends(require_auth),
):
    if len(payload.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be at least 8 characters long.",
        )

    from database import get_user_by_username

    db_user = get_user_by_username(user["username"])
    if not db_user or not verify_password(payload.current_password, db_user["password_hash"]):
        log_auth_event(user["username"], "change_password", get_client_ip(request), "failed")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )

    update_user_password(user["username"], hash_password(payload.new_password))
    revoke_user_tokens(user["username"])
    fresh_token = create_access_token(username=user["username"], role=user["role"])
    _set_auth_cookie(response, fresh_token)
    log_auth_event(user["username"], "change_password", get_client_ip(request), "success")
    return {
        "status": "password_updated",
        "access_token": fresh_token,
        "token_type": "bearer",
    }


# --- Daily Update & Maintenance Endpoints ---

@app.get("/api/system/daily-status")
async def api_daily_status(user: dict = Depends(require_auth)):
    return daily_scheduler.get_status()


@app.post("/api/system/check-updates")
async def api_check_updates(user: dict = Depends(require_auth)):
    info = await asyncio.to_thread(check_for_code_updates)
    daily_scheduler.last_update_check = info
    return info


@app.post("/api/system/run-daily-now")
async def api_run_daily_now(request: Request, user: dict = Depends(require_auth)):
    log_auth_event(user["username"], "system:daily_run", get_client_ip(request), "ok")
    return await daily_scheduler.run_daily_cycle(trigger=f"manual:{user['username']}")


@app.post("/api/system/apply-update")
async def api_apply_update(request: Request, user: dict = Depends(require_auth)):
    log_auth_event(user["username"], "system:apply_update", get_client_ip(request), "started")
    return await asyncio.to_thread(apply_code_update)


# --- Interactive Security Copilot & Enterprise Export Endpoints ---

@app.post("/api/copilot/chat")
async def api_copilot_chat(
    payload: CopilotChatPayload,
    request: Request,
    user: dict = Depends(require_auth),
):
    client_ip = get_client_ip(request)
    allowed, retry_after = check_copilot_rate_limit(f"{user['username']}:{client_ip}")
    if not allowed:
        log_auth_event(user["username"], "copilot:chat", client_ip, "rate_limited")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Copilot rate limit exceeded. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    question = (payload.message or "").strip()
    if not question:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message cannot be empty.")
    if len(question) > MAX_COPILOT_MESSAGE_CHARS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Message exceeds maximum length of {MAX_COPILOT_MESSAGE_CHARS} characters.",
        )

    issues = get_bug_issues(limit=15)
    patterns = get_learned_patterns(limit=10)
    findings = get_recent_findings(limit=5)
    actions = get_pending_actions(limit=8)

    context_snapshot = {
        "orchestrator_state": orchestrator.state,
        "total_cycles": orchestrator.iteration,
        "llm_status": llm_router.get_status(),
        "open_issues": [
            {
                "id": i["id"],
                "title": i["title"],
                "severity": i["severity"],
                "status": i["status"],
                "file": i["file_path"],
                "line": i["line_number"],
                "occurrences": i["occurrences"],
            }
            for i in issues
        ],
        "learned_patterns": [
            {"name": p["pattern_name"], "severity": p["severity"], "occurrences": p["occurrences"]}
            for p in patterns
        ],
        "pending_actions": [
            {"id": a["id"], "type": a["action_type"], "target": a["target"], "status": a["status"]}
            for a in actions
        ],
        "latest_cycle_summaries": [
            {"cycle": f["iteration"], "severity": f["severity"], "report_preview": f["report"][:500]}
            for f in findings
        ],
    }

    prompt = (
        f"LIVE PLATFORM TELEMETRY (JSON):\n{json.dumps(context_snapshot, ensure_ascii=False)}\n\n"
        f"ADMIN QUESTION ({user['username']}):\n{question}"
    )
    try:
        reply, provider = await asyncio.to_thread(
            llm_router.generate_text,
            "SecurityCopilot",
            COPILOT_SYSTEM_PROMPT,
            prompt,
            0.2,
        )
        return {"ok": True, "reply": reply, "provider": provider}
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@app.get("/api/export/sarif")
async def api_export_sarif(user: dict = Depends(require_auth)):
    issues = get_bug_issues(limit=500)
    sarif_doc = build_sarif_report(issues)
    return Response(
        content=json.dumps(sarif_doc, indent=2, ensure_ascii=False),
        media_type="application/sarif+json",
        headers={"Content-Disposition": 'attachment; filename="cyber-audit-report.sarif"'},
    )


@app.get("/api/export/json")
async def api_export_json(user: dict = Depends(require_auth)):
    bundle = {
        "issues": get_bug_issues(limit=500),
        "issue_counts": get_bug_issue_counts(),
        "learned_patterns": get_learned_patterns(limit=200),
        "recent_findings": get_recent_findings(limit=100),
    }
    return Response(
        content=json.dumps(bundle, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="cyber-audit-export.json"'},
    )


# --- Web Setup & Live Configuration Endpoints ---

@app.get("/api/config")
async def api_get_config(user: dict = Depends(require_auth)):
    data = get_safe_config()
    data["llm_status"] = llm_router.get_status()
    data["telegram_enabled"] = telegram_notifier.enabled
    data["daily_status"] = daily_scheduler.get_status()
    return data


@app.post("/api/config")
async def api_update_config(
    payload: Dict[str, Any],
    request: Request,
    user: dict = Depends(require_auth),
):
    try:
        save_result = save_config_updates(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    llm_status = llm_router.reload()
    orchestrator.reload_config()
    daily_scheduler.reload_config()
    if "RULES_DIR" in save_result["updated_keys"]:
        from pathlib import Path
        rule_engine.rules_dir = Path(os.getenv("RULES_DIR") or "./rules").resolve()
        rule_engine.reload()

    log_auth_event(
        user["username"],
        f"config:update({len(save_result['updated_keys'])} keys)",
        get_client_ip(request),
        "ok",
    )
    event_bus.emit(
        event_type="config_updated",
        source="WebSetup",
        message=f"User '{user['username']}' updated {len(save_result['updated_keys'])} settings (live reloaded).",
        level="system",
    )
    return {
        **save_result,
        "llm_status": llm_status,
        "telegram_enabled": telegram_notifier.enabled,
        "daily_status": daily_scheduler.get_status(),
    }


# --- Universal LLM Router Endpoints ---

@app.get("/api/llm/status")
async def api_llm_status(user: dict = Depends(require_auth)):
    return llm_router.get_status()


@app.post("/api/llm/test")
async def api_llm_test(user: dict = Depends(require_auth)):
    return await asyncio.to_thread(llm_router.test_connection)


# --- Deduplicated Issues, False Positive & Auto-Patch Endpoints ---

@app.get("/api/issues")
async def api_list_issues(
    status_filter: Optional[str] = None,
    user: dict = Depends(require_auth),
):
    return {
        "counts": get_bug_issue_counts(),
        "issues": get_bug_issues(status_filter=status_filter, limit=60),
    }


@app.post("/api/issues/{issue_id}/status")
async def api_update_issue_status(
    issue_id: int,
    payload: IssueStatusPayload,
    request: Request,
    user: dict = Depends(require_auth),
):
    if payload.status not in ("open", "false_positive", "resolved"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Status must be one of: open, false_positive, resolved.",
        )
    updated = update_bug_issue_status(issue_id, payload.status, user["username"])
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Issue #{issue_id} not found.")

    log_auth_event(user["username"], f"issue:{issue_id}:{payload.status}", get_client_ip(request), "ok")
    event_bus.emit(
        event_type="issue_updated",
        source="Triage",
        message=f"User '{user['username']}' marked Issue #{issue_id} as `{payload.status}`.",
        level="system",
    )
    return {"ok": True, "issue_id": issue_id, "status": payload.status}


@app.post("/api/issues/{issue_id}/generate-patch")
async def api_generate_patch(
    issue_id: int,
    request: Request,
    user: dict = Depends(require_auth),
):
    try:
        res = await asyncio.to_thread(
            orchestrator.patch_agent.generate_patch_for_issue,
            llm_router,
            issue_id,
            orchestrator._set_activity,
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    if not res.get("ok"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=res.get("error", "Patch generation failed"))
    log_auth_event(user["username"], f"issue:{issue_id}:generate_patch", get_client_ip(request), "ok")
    return res


# --- Protected YAML Rule Engine Endpoints (Phase 4) ---

@app.get("/api/rules")
async def api_list_rules(user: dict = Depends(require_auth)):
    rules = rule_engine.list_rules_public()
    return {
        "total": len(rules),
        "errors": rule_engine.load_errors,
        "rules": rules,
    }


@app.post("/api/rules/reload")
async def api_reload_rules(request: Request, user: dict = Depends(require_auth)):
    info = rule_engine.reload()
    log_auth_event(user["username"], "rules:reload", get_client_ip(request), "ok")
    return info


@app.post("/api/rules/create")
async def api_create_rule(
    payload: CustomRulePayload,
    request: Request,
    user: dict = Depends(require_auth),
):
    try:
        result = rule_engine.add_rule(
            rule_data=payload.model_dump(exclude={"filename"}),
            filename=payload.filename,
        )
        log_auth_event(user["username"], f"rules:add:{payload.id}", get_client_ip(request), "ok")
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


# --- Protected Telegram & Human-in-the-Loop Action Endpoints (Phase 5) ---

@app.post("/api/notifications/test")
async def api_test_telegram(user: dict = Depends(require_auth)):
    return await asyncio.to_thread(telegram_notifier.send_test_message, user["username"])


@app.get("/api/actions")
async def api_list_actions(user: dict = Depends(require_auth)):
    actions = get_pending_actions(limit=30)
    pending_count = sum(1 for a in actions if a["status"] == "pending")
    return {"pending_count": pending_count, "actions": actions}


@app.post("/api/actions/propose")
async def api_propose_action(
    payload: ProposeActionPayload,
    user: dict = Depends(require_auth),
):
    res = propose_high_risk_action(
        action_type=payload.action_type,
        target=payload.target,
        reason=payload.reason,
        severity=payload.severity,
        agent_name=f"Admin({user['username']})",
    )
    if not res.get("queued"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res.get("error", "Invalid action"))
    return res


@app.post("/api/actions/{action_id}/approve")
async def api_approve_action(
    action_id: int,
    request: Request,
    user: dict = Depends(require_auth),
):
    res = await asyncio.to_thread(
        approve_and_execute_action,
        action_id,
        user["username"],
        get_client_ip(request),
    )
    if not res.get("ok") and "not found" in str(res.get("error", "")).lower():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=res["error"])
    return res


@app.post("/api/actions/{action_id}/reject")
async def api_reject_action(
    action_id: int,
    request: Request,
    user: dict = Depends(require_auth),
):
    res = reject_pending_action(action_id, user["username"], get_client_ip(request))
    if not res.get("ok"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res.get("error", "Could not reject action"))
    return res


# --- Protected Agent Control & Telemetry Endpoints ---

@app.post("/api/start")
async def start_agent(request: Request, user: dict = Depends(require_auth)):
    action = orchestrator.start()
    log_auth_event(user["username"], f"agent:{action}", get_client_ip(request), "ok")
    return {"action": action, "state": orchestrator.state, "iterations": orchestrator.iteration}


@app.post("/api/pause")
async def pause_agent(request: Request, user: dict = Depends(require_auth)):
    action = orchestrator.pause()
    log_auth_event(user["username"], f"agent:{action}", get_client_ip(request), "ok")
    return {"action": action, "state": orchestrator.state, "iterations": orchestrator.iteration}


@app.post("/api/stop")
async def stop_agent(request: Request, user: dict = Depends(require_auth)):
    action = orchestrator.stop()
    log_auth_event(user["username"], f"agent:{action}", get_client_ip(request), "ok")
    return {"action": action, "state": orchestrator.state, "iterations": orchestrator.iteration}


@app.get("/api/patterns")
async def list_patterns(user: dict = Depends(require_auth)):
    return {"patterns": get_learned_patterns(limit=50)}


@app.get("/api/audit-logs")
async def list_audit_logs(user: dict = Depends(require_auth)):
    return {"logs": get_recent_auth_logs(limit=30)}


@app.get("/api/status")
async def get_status(user: dict = Depends(require_auth)):
    patterns = get_learned_patterns(limit=25)
    rules = rule_engine.list_rules_public()
    actions = get_pending_actions(limit=20)
    pending_count = sum(1 for a in actions if a["status"] == "pending")
    return {
        "user": user,
        "state": orchestrator.state,
        "activity": orchestrator.current_activity,
        "iterations": orchestrator.iteration,
        "last_run_at": orchestrator.last_run_at,
        "last_error": orchestrator.last_error,
        "agents": orchestrator.agent_statuses,
        "llm": llm_router.get_status(),
        "daily": daily_scheduler.get_status(),
        "issues": get_bug_issues(limit=40),
        "issue_counts": get_bug_issue_counts(),
        "patterns": patterns,
        "patterns_count": len(patterns),
        "rules": rules,
        "rules_count": len(rules),
        "actions": actions,
        "pending_actions_count": pending_count,
        "telegram_enabled": telegram_notifier.enabled,
        "telegram_min_severity": telegram_notifier.min_severity,
        "auth_logs": get_recent_auth_logs(limit=12),
        "findings": get_recent_findings(limit=30),
    }


# --- Protected WebSocket Live Stream ---

@app.websocket("/ws/live")
async def websocket_live_stream(websocket: WebSocket):
    client_ip = get_websocket_client_ip(websocket)
    conn_allowed, _ = check_ws_connect_rate_limit(client_ip)
    if not conn_allowed:
        await websocket.close(code=1008, reason="Rate limit exceeded")
        return

    user = verify_websocket_auth(websocket)
    if not user:
        await websocket.close(code=1008, reason="Authentication required")
        return

    await event_bus.connect(websocket)
    ws_msg_key = f"{user['username']}:{client_ip}"
    try:
        await websocket.send_json(
            event_bus.build_event(
                event_type="state_snapshot",
                source="Orchestrator",
                message=orchestrator.current_activity,
                level="system",
                meta={
                    "state": orchestrator.state,
                    "activity": orchestrator.current_activity,
                    "iterations": orchestrator.iteration,
                    "last_run_at": orchestrator.last_run_at,
                    "last_error": orchestrator.last_error,
                    "agents": orchestrator.agent_statuses,
                    "llm": llm_router.get_status(),
                },
            )
        )
        while True:
            msg = await websocket.receive_text()
            if len(msg.encode("utf-8")) > MAX_WS_MESSAGE_BYTES:
                await websocket.close(code=1009, reason="Message too large")
                break
            msg_allowed, _ = check_ws_message_rate_limit(ws_msg_key)
            if not msg_allowed:
                await websocket.close(code=1008, reason="WebSocket message rate limit exceeded")
                break
            if msg == "ping":
                await websocket.send_text("pong")
            elif msg == "clear":
                event_bus.clear_history()
    except WebSocketDisconnect:
        event_bus.disconnect(websocket)
    except Exception:
        event_bus.disconnect(websocket)
