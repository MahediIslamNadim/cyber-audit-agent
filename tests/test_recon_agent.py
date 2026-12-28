"""Tests for RT-2: Recon & Attack Surface Discovery Agent."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Tuple
import pytest
from fastapi.testclient import TestClient

import auth
import database
import main
from agents.recon_agent import (
    authorize_recon_target,
    discover_common_endpoints,
    inspect_tls_certificate,
    probe_http_surface,
    recon_agent,
)


class _SampleAppHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self.send_response(200)
            self.send_header("Server", "nginx/1.24.0")
            self.send_header("X-Powered-By", "Express")
            self.send_header("Set-Cookie", "session_id=abc123; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><div data-reactroot>Demo App</div></body></html>")
            return

        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"APP_ENV=staging\n")
            return

        if self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi": "3.1.0", "paths": {}}')
            return

        if self.path == "/metrics":
            self.send_response(403)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


@pytest.fixture()
def local_http_server() -> Iterator[Tuple[str, int]]:
    server = HTTPServer(("127.0.0.1", 0), _SampleAppHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch) -> Iterator[TestClient]:
    db_file = tmp_path / "recon_api_test.db"
    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    monkeypatch.setenv("AUTO_START", "false")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "ReconPass!2026")
    monkeypatch.setattr(main.daily_scheduler, "start", lambda: None)
    monkeypatch.setattr(main.daily_scheduler, "stop", lambda: None)
    database.init_db()
    auth.bootstrap_admin_user()
    with TestClient(main.app) as client:
        yield client


def _auth_headers(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "ReconPass!2026"},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_authorize_recon_target_fail_closed_and_ssrf_protection(monkeypatch) -> None:
    monkeypatch.delenv("REDTEAM_ALLOWED_TARGETS", raising=False)

    # Fail-closed when no allowlist is provided
    ok, reason = authorize_recon_target("https://example.com")
    assert ok is False
    assert reason == "no_authorized_scope_configured"

    # Blocks cloud metadata SSRF targets even if wildcard/CIDR is loose
    ok_meta, reason_meta = authorize_recon_target(
        "http://169.254.169.254/latest/meta-data/",
        allowed_targets=["169.254.0.0/16"],
    )
    assert ok_meta is False
    assert reason_meta == "blocked_metadata_or_unspecified_ip"

    # Blocks non-HTTP schemes
    ok_scheme, reason_scheme = authorize_recon_target("file:///etc/passwd", allowed_targets=["localhost"])
    assert ok_scheme is False
    assert reason_scheme.startswith("unsupported_scheme")

    # Wildcard domain matching + anti-spoofing + deny-wins exclusion
    assert authorize_recon_target("https://api.staging.example.com", allowed_targets=["*.staging.example.com"]) == (True, "allowed")
    assert authorize_recon_target("https://evil-staging.example.com", allowed_targets=["*.staging.example.com"])[0] is False
    assert authorize_recon_target(
        "https://prod.staging.example.com",
        allowed_targets=["*.staging.example.com"],
        excluded_targets=["prod.staging.example.com"],
    ) == (False, "excluded_target")


def test_probe_http_surface_and_endpoint_discovery_on_local_target(local_http_server) -> None:
    base_url, _ = local_http_server
    allow = ["127.0.0.1/32"]

    probe = probe_http_surface(base_url, allowed_targets=allow)
    assert probe["ok"] is True
    assert probe["status_code"] == 200
    assert "nginx" in probe["tech_stack"]
    assert "Express" in probe["tech_stack"]
    assert "React" in probe["tech_stack"]
    assert any("nginx/1.24.0" in v for v in probe["version_leaks"])
    assert "content-security-policy" in probe["missing_security_headers"]
    assert probe["cookie_issues"][0]["cookie"] == "session_id"
    assert "HttpOnly" in probe["cookie_issues"][0]["missing_flags"]

    ep = discover_common_endpoints(
        base_url,
        paths=[".env", "openapi.json", "metrics", "nonexistent"],
        allowed_targets=allow,
    )
    assert ep["ok"] is True
    by_path = {item["path"]: item for item in ep["discovered"]}
    assert by_path["/.env"]["severity"] == "HIGH"
    assert by_path["/openapi.json"]["severity"] == "LOW"
    assert by_path["/metrics"]["status_code"] == 403
    assert by_path["/metrics"]["severity"] == "INFO"
    assert "/nonexistent" not in by_path


def test_inspect_tls_certificate_detects_weak_protocol_and_expiry(monkeypatch) -> None:
    soon_expiry = (datetime.now(timezone.utc) + timedelta(days=5)).strftime("%b %d %H:%M:%S %Y GMT")

    class _DummyTLSSock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self):
            return {
                "notAfter": soon_expiry,
                "subjectAltName": (("DNS", "api.lab.example.com"),),
            }

        def version(self):
            return "TLSv1.1"

        def cipher(self):
            return ("ECDHE-RSA-AES128-SHA", "TLSv1.1", 128)

    class _DummyRawSock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _DummyCtx:
        def wrap_socket(self, sock, server_hostname=None):
            return _DummyTLSSock()

    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=5.0: _DummyRawSock())
    monkeypatch.setattr(ssl, "create_default_context", lambda: _DummyCtx())

    res = inspect_tls_certificate("api.lab.example.com", allowed_targets=["*.lab.example.com"])
    assert res["ok"] is True
    assert res["weak_protocol"] is True
    assert res["expiring_soon"] is True
    assert res["severity"] == "HIGH"
    assert "api.lab.example.com" in res["sans"]


def test_recon_agent_run_surface_scan_and_api_endpoint(local_http_server, api_client) -> None:
    base_url, _ = local_http_server

    # Direct surface scan aggregates HIGH finding from /.env
    scan = recon_agent.run_surface_scan(
        target_url=base_url,
        allowed_targets=["127.0.0.1"],
        check_endpoints=True,
        check_tls=False,
    )
    assert scan["ok"] is True
    assert scan["severity"] == "HIGH"
    assert scan["attack_surface_score"] >= 35

    headers = _auth_headers(api_client)

    # Unauthorized target via API must return 403 Forbidden
    denied = api_client.post(
        "/api/redteam/recon/scan",
        headers=headers,
        json={"target_url": "https://unauthorized.example.com", "allowed_targets": ["127.0.0.1"]},
    )
    assert denied.status_code == 403

    # Authorized local target via API returns 200 OK with attack-surface report
    allowed = api_client.post(
        "/api/redteam/recon/scan",
        headers=headers,
        json={
            "target_url": base_url,
            "allowed_targets": ["127.0.0.1"],
            "check_endpoints": True,
            "check_tls": False,
        },
    )
    assert allowed.status_code == 200
    body = allowed.json()
    assert body["ok"] is True
    assert body["severity"] == "HIGH"
    assert "nginx" in body["tech_stack"]
