"""Tests for RT-1: Red Team Scope & Rules-of-Engagement (RoE) Guardrail Engine."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

import auth
import database
import main
import tools
from scope_guard import (
    ScopeViolationError,
    scope_guard,
    validate_cidr_or_ip,
    validate_domain_pattern,
)


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "roe_test.db"
    repo_dir = tmp_path / "authorized_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('ok')\n", encoding="utf-8")

    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    monkeypatch.setenv("AUTO_START", "false")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "RedTeamPass!2026")
    monkeypatch.setattr(main.daily_scheduler, "start", lambda: None)
    monkeypatch.setattr(main.daily_scheduler, "stop", lambda: None)

    database.init_db()
    auth.bootstrap_admin_user()
    scope_guard.reset_rate_limits()
    return tmp_path, repo_dir


def _auth_headers(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "RedTeamPass!2026"},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_fail_closed_when_no_active_engagement(isolated_env) -> None:
    decision = scope_guard.check_target("https://staging.example.com/api", action="recon")
    assert decision.allowed is False
    assert decision.reason == "no_active_engagement"

    with pytest.raises(ScopeViolationError):
        scope_guard.assert_in_scope("10.0.0.5", action="port_scan")


def test_domain_wildcard_anti_spoofing_and_exclusions(isolated_env) -> None:
    database.create_engagement(
        name="Web Staging Red Team",
        allowed_domains=["*.staging.example.com", "portal.example.org"],
        excluded_targets=["prod.staging.example.com", "https://api.staging.example.com/admin/destroy"],
        safe_mode=True,
        max_requests_per_min=50,
    )

    # Allowed exact and wildcard subdomains
    assert scope_guard.check_target("https://api.staging.example.com/v1/health").allowed is True
    assert scope_guard.check_target("portal.example.org").allowed is True

    # Anti-spoofing: suffix lookalikes and root domain must NOT match '*.staging.example.com'
    spoof = scope_guard.check_target("evil-staging.example.com")
    assert spoof.allowed is False
    assert spoof.reason == "not_in_allowlist"

    root = scope_guard.check_target("staging.example.com")
    assert root.allowed is False
    assert root.reason == "not_in_allowlist"

    # Deny-wins exclusions override wildcard allowlist
    excluded_host = scope_guard.check_target("https://prod.staging.example.com/login")
    assert excluded_host.allowed is False
    assert excluded_host.reason == "excluded_target"

    excluded_url = scope_guard.check_target("https://api.staging.example.com/admin/destroy?force=1")
    assert excluded_url.allowed is False
    assert excluded_url.reason == "excluded_target"


def test_ip_cidr_containment_and_deny_wins_exclusion(isolated_env) -> None:
    database.create_engagement(
        name="Internal Subnet Exercise",
        allowed_cidrs=["10.20.0.0/24", "fd00:1234::/64"],
        excluded_targets=["10.20.0.1", "10.20.0.10/31"],
        safe_mode=True,
        max_requests_per_min=50,
    )

    assert scope_guard.check_target("10.20.0.42").allowed is True
    assert scope_guard.check_target("10.20.0.128/28").allowed is True
    assert scope_guard.check_target("http://10.20.0.42:8080/status").allowed is True
    assert scope_guard.check_target("fd00:1234::42").allowed is True

    # Out of subnet
    assert scope_guard.check_target("10.20.1.5").reason == "not_in_allowlist"
    assert scope_guard.check_target("10.20.0.0/16").reason == "not_in_allowlist"

    # Excluded gateway and jumpbox CIDR
    assert scope_guard.check_target("10.20.0.1").reason == "excluded_target"
    assert scope_guard.check_target("10.20.0.11").reason == "excluded_target"


def test_repo_path_containment_testing_window_safe_mode_and_rate_limit(isolated_env) -> None:
    tmp_path, repo_dir = isolated_env
    now = datetime.now(timezone.utc)
    database.create_engagement(
        name="Time-Boxed Safe Mode Audit",
        allowed_domains=["app.local.test"],
        allowed_repos=[str(repo_dir)],
        safe_mode=True,
        max_requests_per_min=2,
        window_start_utc=(now - timedelta(hours=1)).isoformat(),
        window_end_utc=(now + timedelta(hours=1)).isoformat(),
    )

    # Repo path containment & traversal defense
    assert scope_guard.check_target(str(repo_dir / "app.py"), target_type="repo", consume_rate_limit=False).allowed is True
    traversal = scope_guard.check_target(str(repo_dir / ".." / "outside.txt"), target_type="repo", consume_rate_limit=False)
    assert traversal.allowed is False
    assert traversal.reason == "not_in_allowlist"

    # Safe-mode blocks destructive actions
    destructive = scope_guard.check_target("app.local.test", action="exploit_write", destructive=True, consume_rate_limit=False)
    assert destructive.allowed is False
    assert destructive.reason == "blocked_by_safe_mode"

    # Outside testing window is blocked
    future_time = now + timedelta(hours=3)
    outside = scope_guard.check_target("app.local.test", now_utc=future_time, consume_rate_limit=False)
    assert outside.allowed is False
    assert outside.reason == "outside_testing_window"

    # Sliding-window rate limit (max 2 requests per minute)
    assert scope_guard.check_target("app.local.test", consume_rate_limit=True).allowed is True
    assert scope_guard.check_target("app.local.test", consume_rate_limit=True).allowed is True
    third = scope_guard.check_target("app.local.test", consume_rate_limit=True)
    assert third.allowed is False
    assert third.reason == "rate_limit_exceeded"
    assert third.retry_after_seconds >= 1


def test_validators_and_tool_pre_execution_enforcement(isolated_env) -> None:
    with pytest.raises(ValueError):
        validate_domain_pattern("*")
    with pytest.raises(ValueError):
        validate_cidr_or_ip("999.999.999.999")

    assert validate_domain_pattern("*.App.Example.COM.") == "*.app.example.com"
    assert validate_cidr_or_ip("192.168.10.5/24") == "192.168.10.0/24"

    database.create_engagement(
        name="Tool Enforcement Test",
        allowed_cidrs=["10.50.0.0/24"],
        excluded_targets=["10.50.0.2"],
        safe_mode=True,
    )

    # Agent scope verification tool
    res_ok = tools.verify_redteam_scope("10.50.0.25", action="recon")
    assert res_ok["allowed"] is True

    # propose_remediation_action(block_ip) must be blocked by RoE safe_mode / exclusion
    blocked = tools.propose_remediation_action("block_ip", "10.50.0.2", "Test block")
    assert blocked["queued"] is False
    assert "RoE BLOCKED" in blocked["error"]


def test_redteam_scope_api_endpoints(isolated_env) -> None:
    with TestClient(main.app) as client:
        headers = _auth_headers(client)

        create_res = client.post(
            "/api/redteam/engagements",
            headers=headers,
            json={
                "name": "Q4 Authorized Pentest",
                "description": "Staging API & internal lab",
                "allowed_domains": ["*.lab.example.com"],
                "allowed_cidrs": ["10.99.0.0/24"],
                "excluded_targets": ["db.lab.example.com"],
                "safe_mode": True,
                "max_requests_per_min": 20,
                "activate": True,
            },
        )
        assert create_res.status_code == 200
        eng_id = create_res.json()["engagement"]["id"]

        list_res = client.get("/api/redteam/engagements", headers=headers)
        assert list_res.status_code == 200
        assert list_res.json()["active_engagement"]["id"] == eng_id

        check_ok = client.post(
            "/api/redteam/scope/check",
            headers=headers,
            json={"target": "https://api.lab.example.com/health", "action": "recon"},
        )
        assert check_ok.status_code == 200
        assert check_ok.json()["decision"]["allowed"] is True

        check_denied = client.post(
            "/api/redteam/scope/check",
            headers=headers,
            json={"target": "db.lab.example.com", "action": "recon"},
        )
        assert check_denied.status_code == 200
        assert check_denied.json()["decision"]["allowed"] is False
        assert check_denied.json()["decision"]["reason"] == "excluded_target"

        logs_res = client.get("/api/redteam/roe-logs", headers=headers)
        assert logs_res.status_code == 200
        assert len(logs_res.json()["logs"]) >= 2

        act_res = client.post(f"/api/redteam/engagements/{eng_id}/activate", headers=headers)
        assert act_res.status_code == 200
        assert act_res.json()["engagement"]["active"] is True
