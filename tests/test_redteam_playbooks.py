"""Offline pytest suite for RT-7 Red Team Playbooks & Campaign Orchestrator."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import database
import main
from auth import COOKIE_NAME, create_access_token
from redteam_playbooks import (
    BUILTIN_PLAYBOOKS,
    RedTeamCampaignEngine,
    ScopeViolationError,
    validate_campaign_scope,
)


def test_builtin_playbook_catalog_integrity():
    assert len(BUILTIN_PLAYBOOKS) >= 4
    expected_ids = {
        "web-api-perimeter",
        "linux-vps-hardening",
        "ai-llm-atlas-abuse",
        "supply-chain-secrets",
    }
    assert expected_ids.issubset(set(BUILTIN_PLAYBOOKS.keys()))

    seen_step_ids = set()
    for pb_id, pb in BUILTIN_PLAYBOOKS.items():
        public = pb.to_public_dict()
        assert public["playbook_id"] == pb_id
        assert public["step_count"] == len(pb.steps) >= 3
        assert len(public["mitre_techniques"]) >= 3
        for step in pb.steps:
            assert step.step_id not in seen_step_ids
            seen_step_ids.add(step.step_id)
            assert step.safety_level in {"passive", "safe_active"}
            assert len(step.expected_telemetry) >= 1
            assert step.remediation_hint


def test_scope_and_roe_guardrails():
    # Allowed cases: exact host, URL host extraction, subdomain wildcard, CIDR
    exact = validate_campaign_scope("https://staging.example.com:8443/api", ["staging.example.com"])
    assert exact["authorized"] is True
    assert exact["normalized_target"] == "staging.example.com"

    sub = validate_campaign_scope("api.staging.example.com", ["*.staging.example.com"])
    assert sub["authorized"] is True
    assert sub["matched_rule"] == "*.staging.example.com"

    cidr = validate_campaign_scope("10.20.0.42", ["10.20.0.0/24"])
    assert cidr["authorized"] is True
    assert cidr["matched_rule"] == "10.20.0.0/24"

    # Blocked cases: empty target/scope, wildcards, cloud metadata, out-of-scope
    with pytest.raises(ScopeViolationError):
        validate_campaign_scope("", ["example.com"])

    with pytest.raises(ScopeViolationError):
        validate_campaign_scope("example.com", [])

    with pytest.raises(ScopeViolationError):
        validate_campaign_scope("example.com", ["*"])

    with pytest.raises(ScopeViolationError):
        validate_campaign_scope("10.0.0.1", ["0.0.0.0/0"])

    with pytest.raises(ScopeViolationError):
        validate_campaign_scope("169.254.169.254", ["169.254.0.0/16"])

    with pytest.raises(ScopeViolationError):
        validate_campaign_scope("http://metadata.google.internal/computeMetadata/v1/", ["metadata.google.internal"])

    with pytest.raises(ScopeViolationError):
        validate_campaign_scope("evil.attacker.org", ["*.example.com", "10.20.0.0/24"])


def test_campaign_execution_persistence_and_purple_team_gaps(tmp_path):
    db_file = str(tmp_path / "rt7_campaigns.db")
    engine = RedTeamCampaignEngine(db_path=db_file)

    emitted_events = []

    class _DummyBus:
        def emit(self, **kwargs):
            emitted_events.append(kwargs)

    campaign = engine.run_campaign(
        playbook_id="web-api-perimeter",
        target="https://app.example.com",
        authorized_scope=["*.example.com"],
        dry_run=True,
        operator_note="Quarterly perimeter purple-team check",
        observed_telemetry=["nginx_access_log", "auth_failure_log"],
        event_bus=_DummyBus(),
    )

    assert campaign["campaign_id"].startswith("rtc-")
    assert campaign["status"] == "completed"
    assert campaign["dry_run"] is True
    assert campaign["target"] == "app.example.com"
    assert len(campaign["integrity_sha256"]) == 64
    assert len(campaign["steps"]) == 4

    # 2 of 4 steps matched telemetry => 50.0% coverage
    purple = campaign["purple_team"]
    assert purple["total_steps"] == 4
    assert purple["completed_steps"] == 4
    assert purple["detected_controls"] == 2
    assert purple["detection_coverage_pct"] == 50.0
    assert purple["detection_gaps_count"] == 4  # Every step still has at least 1 unobserved signal
    assert "T1190" in purple["mitre_techniques_tested"]

    # Persistence check
    fetched = engine.get_campaign(campaign["campaign_id"])
    assert fetched is not None
    assert fetched["integrity_sha256"] == campaign["integrity_sha256"]
    listed = engine.list_campaigns(limit=10)
    assert len(listed) == 1
    assert listed[0]["campaign_id"] == campaign["campaign_id"]

    # EventBus check
    event_types = [e["event_type"] for e in emitted_events]
    assert "redteam_campaign_started" in event_types
    assert "redteam_campaign_completed" in event_types


def test_redteam_playbook_and_campaign_api_endpoints(tmp_path, monkeypatch):
    test_db = str(tmp_path / "api_rt7.db")
    monkeypatch.setattr(database, "DB_NAME", test_db)
    database.init_db()
    main.redteam_campaigns._initialized_paths.clear()

    client = TestClient(main.app)

    # 1. Unauthenticated requests must be rejected with 401
    assert client.get("/api/redteam/playbooks").status_code == 401
    assert client.get("/api/redteam/campaigns").status_code == 401

    # 2. Authenticate via signed session cookie
    token = create_access_token("admin", "admin")
    client.cookies.set(COOKIE_NAME, token)

    pb_resp = client.get("/api/redteam/playbooks")
    assert pb_resp.status_code == 200
    pb_data = pb_resp.json()
    assert pb_data["count"] >= 4

    # 3. Unknown playbook -> 400
    bad_pb = client.post(
        "/api/redteam/campaigns",
        json={
            "playbook_id": "nonexistent-playbook",
            "target": "staging.example.com",
            "authorized_scope": ["staging.example.com"],
        },
    )
    assert bad_pb.status_code == 400

    # 4. Out-of-scope target -> 403
    out_of_scope = client.post(
        "/api/redteam/campaigns",
        json={
            "playbook_id": "ai-llm-atlas-abuse",
            "target": "169.254.169.254",
            "authorized_scope": ["staging.example.com"],
        },
    )
    assert out_of_scope.status_code == 403

    # 5. Valid authorized campaign -> 200
    created = client.post(
        "/api/redteam/campaigns",
        json={
            "playbook_id": "ai-llm-atlas-abuse",
            "target": "agent.example.com",
            "authorized_scope": ["*.example.com"],
            "dry_run": False,
            "operator_note": "ATLAS guardrail test",
            "observed_telemetry": ["prompt_guardrail_block", "tool_policy_violation_log", "dlp_secret_redaction"],
        },
    )
    assert created.status_code == 200
    camp = created.json()["campaign"]
    assert camp["dry_run"] is False
    assert camp["purple_team"]["detection_coverage_pct"] == 100.0
    assert camp["steps"][0]["status"] == "completed"

    # 6. List & Detail endpoints
    list_resp = client.get("/api/redteam/campaigns")
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] == 1

    detail_resp = client.get(f"/api/redteam/campaigns/{camp['campaign_id']}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["campaign"]["campaign_id"] == camp["campaign_id"]

    missing_resp = client.get("/api/redteam/campaigns/rtc-doesnotexist")
    assert missing_resp.status_code == 404
