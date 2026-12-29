"""Offline pytest suite for enterprise UI templates, HTTP 429 backoff, and /api/llm/models."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import main as app_main
from agents.orchestrator import MultiAgentOrchestrator


def test_orchestrator_rate_limit_exponential_backoff() -> None:
    orch = MultiAgentOrchestrator()
    orch.retry_seconds = 30
    orch.consecutive_rate_limits = 0

    w1, rl1 = orch._compute_error_backoff("freellmapi HTTP 429: rate_limit_exceeded key_quota")
    assert rl1 is True
    assert w1 == 60

    w2, rl2 = orch._compute_error_backoff("HTTP 429 Too Many Requests")
    assert rl2 is True
    assert w2 == 120

    w3, rl3 = orch._compute_error_backoff("HTTP 429 rate limit")
    assert rl3 is True
    assert w3 == 240

    # Cap at 600s
    orch.consecutive_rate_limits = 5
    w_cap, rl_cap = orch._compute_error_backoff("429 rate_limit")
    assert rl_cap is True
    assert w_cap == 600

    # Non-rate-limit error resets consecutive_rate_limits
    w_norm, rl_norm = orch._compute_error_backoff("Connection reset by peer")
    assert rl_norm is False
    assert w_norm == 30
    assert orch.consecutive_rate_limits == 0


def test_templates_and_llm_models_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app_main.app)

    # /login renders cleanly
    login_resp = client.get("/login")
    assert login_resp.status_code == 200
    assert "Sign In to Console" in login_resp.text
    assert "togglePw" in login_resp.text

    # /api/llm/models must require auth
    assert client.get("/api/llm/models").status_code == 401

    # Mock authenticated user for /, /setup, and /api/llm/models
    monkeypatch.setattr(app_main, "get_optional_user", lambda req: {"username": "admin", "role": "admin"})
    app_main.app.dependency_overrides[app_main.require_auth] = lambda: {"username": "admin", "role": "admin"}
    monkeypatch.setattr(
        app_main.llm_router,
        "fetch_freellm_models",
        lambda: {"ok": True, "models": ["gemini-2.5-flash", "llama-3.3-70b-versatile"], "endpoint": "https://demo/v1/models"},
    )
    try:
        dash = client.get("/")
        assert dash.status_code == 200
        assert "smartAlert" in dash.text
        assert "Autonomous SOC Console" in dash.text

        setup = client.get("/setup")
        assert setup.status_code == 200
        assert "Fetch Models" in setup.text
        assert "Apply Free-Tier Safe Preset" in setup.text

        models_resp = client.get("/api/llm/models")
        assert models_resp.status_code == 200
        data = models_resp.json()
        assert data["ok"] is True
        assert "llama-3.3-70b-versatile" in data["models"]
    finally:
        app_main.app.dependency_overrides.pop(app_main.require_auth, None)
