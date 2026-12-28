"""Tests for Step 11: Structured JSON Logging & /metrics Observability Endpoint."""

import json
import logging
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

import auth
import database
import main
from event_bus import StructuredJsonFormatter, event_bus


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "metrics_test.db"
    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    monkeypatch.setenv("AUTO_START", "false")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "MetricsPass!2026")
    monkeypatch.setattr(main.daily_scheduler, "start", lambda: None)
    monkeypatch.setattr(main.daily_scheduler, "stop", lambda: None)
    event_bus.reset_metrics()
    database.init_db()
    auth.bootstrap_admin_user()
    with TestClient(main.app) as test_client:
        yield test_client
    event_bus.reset_metrics()


def _auth_headers(client: TestClient) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"username": "admin", "password": "MetricsPass!2026"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_structured_json_formatter_outputs_valid_json() -> None:
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="cyber.test",
        level=logging.WARNING,
        pathname=__file__,
        lineno=42,
        msg="Fallback triggered for %s",
        args=("gemini",),
        exc_info=None,
    )
    record.event_type = "llm_fallback"
    record.source = "LLMRouter"
    record.meta = {"provider": "freellmapi"}

    formatted = formatter.format(record)
    parsed = json.loads(formatted)
    assert parsed["level"] == "WARNING"
    assert parsed["logger"] == "cyber.test"
    assert parsed["message"] == "Fallback triggered for gemini"
    assert parsed["event_type"] == "llm_fallback"
    assert parsed["source"] == "LLMRouter"
    assert parsed["meta"]["provider"] == "freellmapi"
    assert "timestamp" in parsed


def test_event_bus_tracks_agent_runtime_and_llm_fallback_rate() -> None:
    event_bus.reset_metrics()
    event_bus.record_agent_runtime("CodeAuditAgent", 120.5, ok=True)
    event_bus.record_agent_runtime("CodeAuditAgent", 179.5, ok=False)
    event_bus.record_llm_call("freellmapi", fallback_used=False, ok=True, duration_ms=250.0)
    event_bus.emit(
        event_type="llm_fallback",
        source="LLMRouter",
        message="Primary timed out, switched to gemini",
        level="warn",
        meta={"provider": "gemini", "fallback_used": True, "latency_ms": 350.0},
    )

    snap = event_bus.get_metrics_snapshot()
    agent = snap["agent_runtime"]["CodeAuditAgent"]
    assert agent["runs"] == 2
    assert agent["errors"] == 1
    assert agent["avg_ms"] == 150.0
    assert agent["max_ms"] == 179.5

    llm = snap["llm"]
    assert llm["total_calls"] == 2
    assert llm["fallback_calls"] == 1
    assert llm["fallback_rate"] == 0.5
    assert llm["avg_latency_ms"] == 300.0
    assert snap["events"]["by_type"]["llm_fallback"] == 1


def test_metrics_endpoint_auth_json_and_prometheus_output(client: TestClient) -> None:
    # Unauthenticated access is blocked
    assert client.get("/metrics").status_code == 401

    # Seed findings and issues to verify trend aggregation
    database.save_finding(1, "repo", "HIGH", "SQLi found")
    database.save_finding(2, "repo", "LOW", "Minor lint")
    database.upsert_bug_issue("SQL Injection", "Injection", "HIGH", "desc", "fix", "app.py", 10, 1)

    event_bus.record_agent_runtime("ServerMonitorAgent", 85.0, ok=True)
    event_bus.record_llm_call("freellmapi", fallback_used=False, ok=True, duration_ms=110.0)

    headers = _auth_headers(client)
    # Trigger a tracked request before reading /metrics
    assert client.get("/health").status_code == 200

    res_json = client.get("/metrics", headers=headers)
    assert res_json.status_code == 200
    body = res_json.json()
    assert body["health"]["status"] == "ok"
    assert body["agent_runtime"]["ServerMonitorAgent"]["runs"] == 1
    assert body["llm"]["total_calls"] == 1
    assert body["findings_trend"]["by_severity"]["HIGH"] == 1
    assert body["findings_trend"]["by_severity"]["LOW"] == 1
    assert body["findings_trend"]["issue_counts"]["open"] == 1
    assert body["http"]["total_requests"] >= 2

    res_prom = client.get("/metrics?format=prometheus", headers=headers)
    assert res_prom.status_code == 200
    assert "text/plain" in res_prom.headers["content-type"]
    text = res_prom.text
    assert "cyber_agent_uptime_seconds" in text
    assert "cyber_agent_llm_fallback_rate 0.0" in text
    assert 'cyber_agent_agent_runtime_avg_ms{agent="ServerMonitorAgent"} 85.0' in text
    assert 'cyber_agent_findings_by_severity{severity="HIGH"} 1' in text
