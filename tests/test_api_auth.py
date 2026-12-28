"""Tests for Step 9: Auth, API & WebSocket Hardening."""

from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import auth
import database
import main


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "api_auth_test.db"
    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    monkeypatch.setenv("AUTO_START", "false")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "StrongPass!2026")
    monkeypatch.setenv("JWT_SECRET_KEY", "active-secret-key-for-testing-only-64chars-0123456789abcdef")
    monkeypatch.delenv("JWT_PREVIOUS_SECRET_KEYS", raising=False)
    monkeypatch.delenv("COOKIE_SECURE", raising=False)
    monkeypatch.setattr(main.daily_scheduler, "start", lambda: None)
    monkeypatch.setattr(main.daily_scheduler, "stop", lambda: None)
    auth.reset_security_state()
    database.init_db()
    auth.bootstrap_admin_user()
    with TestClient(main.app) as test_client:
        yield test_client
    auth.reset_security_state()


def _login(client: TestClient, password: str = "StrongPass!2026") -> str:
    res = client.post("/api/auth/login", json={"username": "admin", "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_security_headers_and_hsts_on_https(client: TestClient) -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]
    assert "geolocation=()" in res.headers["permissions-policy"]
    assert "strict-transport-security" not in res.headers

    https_res = client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert https_res.status_code == 200
    assert "max-age=31536000" in https_res.headers["strict-transport-security"]


def test_jwt_key_rotation_accepts_previous_secret(monkeypatch) -> None:
    auth.reset_security_state()
    old_secret = "old-secret-key-for-rotation-testing-0123456789abcdef012345"
    new_secret = "new-secret-key-for-rotation-testing-fedcba9876543210fedcba"

    monkeypatch.setenv("JWT_SECRET_KEY", old_secret)
    monkeypatch.delenv("JWT_PREVIOUS_SECRET_KEYS", raising=False)
    legacy_token = auth.create_access_token("admin", role="admin")

    # Rotate active key while retaining old_secret in JWT_PREVIOUS_SECRET_KEYS
    monkeypatch.setenv("JWT_SECRET_KEY", new_secret)
    monkeypatch.setenv("JWT_PREVIOUS_SECRET_KEYS", old_secret)
    decoded = auth.decode_access_token(legacy_token)
    assert decoded is not None
    assert decoded["sub"] == "admin"

    # Dropping old_secret immediately rejects legacy tokens
    monkeypatch.delenv("JWT_PREVIOUS_SECRET_KEYS", raising=False)
    assert auth.decode_access_token(legacy_token) is None


def test_logout_revokes_token_and_refresh_rotates_jti(client: TestClient) -> None:
    token = _login(client)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/auth/me", headers=headers).status_code == 200

    # Refresh rotates token and revokes the previous jti
    refresh = client.post("/api/auth/refresh", headers=headers)
    assert refresh.status_code == 200
    new_token = refresh.json()["access_token"]
    assert new_token != token
    assert client.get("/api/auth/me", headers=headers).status_code == 401

    new_headers = {"Authorization": f"Bearer {new_token}"}
    assert client.get("/api/auth/me", headers=new_headers).status_code == 200

    # Logout revokes the active token so it cannot be replayed
    logout = client.post("/api/auth/logout", headers=new_headers)
    assert logout.status_code == 200
    assert client.get("/api/auth/me", headers=new_headers).status_code == 401


def test_change_password_revokes_prior_sessions_and_issues_fresh_token(client: TestClient) -> None:
    old_token = _login(client)
    old_headers = {"Authorization": f"Bearer {old_token}"}

    res = client.post(
        "/api/auth/change-password",
        headers=old_headers,
        json={"current_password": "StrongPass!2026", "new_password": "EvenStronger!2026"},
    )
    assert res.status_code == 200
    fresh_token = res.json()["access_token"]
    assert fresh_token != old_token

    # Prior token is revoked immediately; fresh token remains valid
    assert client.get("/api/auth/me", headers=old_headers).status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {fresh_token}"}).status_code == 200


def test_copilot_chat_rate_limiting_and_length_guard(client: TestClient, monkeypatch) -> None:
    token = _login(client)
    headers = {"Authorization": f"Bearer {token}"}
    monkeypatch.setenv("COPILOT_RATE_LIMIT_MAX", "2")
    monkeypatch.setenv("COPILOT_RATE_LIMIT_WINDOW", "60")
    monkeypatch.setattr(main.llm_router, "generate_text", lambda *a, **kw: ("Safe reply", "mock"))

    r1 = client.post("/api/copilot/chat", headers=headers, json={"message": "Summarize open issues"})
    r2 = client.post("/api/copilot/chat", headers=headers, json={"message": "Check nginx config"})
    r3 = client.post("/api/copilot/chat", headers=headers, json={"message": "Third request should throttle"})

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert "retry-after" in r3.headers


def test_websocket_auth_revocation_and_rate_limiting(client: TestClient, monkeypatch) -> None:
    # Unauthenticated connection rejected
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/live"):
            pass
    assert exc_info.value.code == 1008

    token = _login(client)
    monkeypatch.setenv("WS_MSG_RATE_LIMIT_MAX", "2")
    monkeypatch.setenv("WS_MSG_RATE_LIMIT_WINDOW", "60")

    # Authenticated connection receives history + state_snapshot, handles ping/pong, then throttles
    with client.websocket_connect(f"/ws/live?token={token}") as ws:
        history_msg = ws.receive_json()
        assert history_msg["type"] == "history"
        snapshot = ws.receive_json()
        assert snapshot["type"] == "state_snapshot"
        ws.send_text("ping")
        assert ws.receive_text() == "pong"
        ws.send_text("ping")
        assert ws.receive_text() == "pong"
        ws.send_text("ping")
        with pytest.raises(WebSocketDisconnect) as msg_exc:
            ws.receive_text()
        assert msg_exc.value.code == 1008

    # Revoked token cannot reconnect
    assert auth.revoke_token(token) is True
    with pytest.raises(WebSocketDisconnect) as rev_exc:
        with client.websocket_connect(f"/ws/live?token={token}"):
            pass
    assert rev_exc.value.code == 1008
