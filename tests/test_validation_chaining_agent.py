"""Offline pytest suite for RT-4 Control Verifier & Attack Path Chaining Agent."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
import pytest
from fastapi.testclient import TestClient

import main as app_main
from agents.validation_chaining_agent import (
    authorize_validation_target,
    build_attack_paths,
    validation_chaining_agent,
    verify_finding_controls,
)


class _VulnerableControlHandler(BaseHTTPRequestHandler):
    """Local ephemeral HTTP server simulating misconfigured & hardened endpoints."""

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS, TRACE, PUT")
        self.end_headers()

    def do_GET(self):
        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"SUPER_SECRET_TOKEN=do_not_leak_in_evidence\n")
            return

        if self.path == "/hardened":
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Set-Cookie", "sid=abc123; HttpOnly; Secure; SameSite=Strict")
            self.end_headers()
            self.wfile.write(b"ok")
            return

        origin = self.headers.get("Origin")
        self.send_response(200)
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "session_id=weak_cookie_val; Path=/")
        self.end_headers()
        self.wfile.write(b"hello")


@pytest.fixture()
def local_test_server():
    server = HTTPServer(("127.0.0.1", 0), _VulnerableControlHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_authorize_validation_target_fail_closed_and_ssrf_guardrails():
    # Fail-closed when no allowlist is configured
    allowed, reason, _ = authorize_validation_target(
        "https://staging.example.com", allowed_targets=[]
    )
    assert not allowed
    assert "Fail-closed" in reason

    # Cloud metadata / IMDS blocked even if allowlisted
    allowed_imds, reason_imds, _ = authorize_validation_target(
        "http://169.254.169.254/latest/meta-data/",
        allowed_targets=["169.254.0.0/16"],
    )
    assert not allowed_imds
    assert "SSRF" in reason_imds

    # Deny always wins over wildcard allowlist
    allowed_deny, _, _ = authorize_validation_target(
        "https://prod.example.com",
        allowed_targets=["*.example.com"],
        excluded_targets=["prod.example.com"],
    )
    assert not allowed_deny

    # Wildcard anti-spoofing: evil-example.com must NOT match *.example.com
    allowed_spoof, _, _ = authorize_validation_target(
        "https://evil-example.com",
        allowed_targets=["*.example.com"],
    )
    assert not allowed_spoof

    # Valid authorized target passes
    ok, _, norm = authorize_validation_target(
        "https://api.example.com/health",
        allowed_targets=["*.example.com"],
    )
    assert ok
    assert norm == "https://api.example.com/health"


def test_non_destructive_control_verifiers_confirmed_and_hardened(local_test_server):
    allow = ["127.0.0.1"]

    # 1. Missing security headers confirmed on root, not reproduced on /hardened
    hdr_vuln = verify_finding_controls(
        local_test_server, "missing_security_headers", allowed_targets=allow
    )
    assert hdr_vuln.status == "CONFIRMED"
    assert "content-security-policy" in hdr_vuln.evidence["missing_headers"]

    hdr_ok = verify_finding_controls(
        f"{local_test_server}/hardened", "missing_security_headers", allowed_targets=allow
    )
    assert hdr_ok.status == "NOT_REPRODUCED"

    # 2. Permissive CORS reflection confirmed
    cors_res = verify_finding_controls(
        local_test_server, "cors_misconfiguration", allowed_targets=allow
    )
    assert cors_res.status == "CONFIRMED"
    assert cors_res.severity == "HIGH"

    # 3. Insecure cookie flags confirmed on root, clean on /hardened
    cookie_vuln = verify_finding_controls(
        local_test_server, "insecure_cookie_flags", allowed_targets=allow
    )
    assert cookie_vuln.status == "CONFIRMED"
    assert cookie_vuln.evidence["weak_cookies"][0]["cookie_name"] == "session_id"

    cookie_ok = verify_finding_controls(
        f"{local_test_server}/hardened", "insecure_cookie_flags", allowed_targets=allow
    )
    assert cookie_ok.status == "NOT_REPRODUCED"

    # 4. Exposed /.env confirmed WITHOUT leaking secret value in evidence
    env_res = verify_finding_controls(
        local_test_server,
        "exposed_sensitive_endpoint",
        allowed_targets=allow,
        diagnostic_path="/.env",
    )
    assert env_res.status == "CONFIRMED"
    assert env_res.severity == "HIGH"
    assert env_res.evidence["body_redacted"] is True
    assert "do_not_leak_in_evidence" not in str(env_res.to_dict())

    # 5. Risky HTTP methods (TRACE, PUT) confirmed via OPTIONS
    opt_res = verify_finding_controls(
        local_test_server, "http_methods_exposure", allowed_targets=allow
    )
    assert opt_res.status == "CONFIRMED"
    assert "TRACE" in opt_res.evidence["risky_methods"]
    assert "PUT" in opt_res.evidence["risky_methods"]

    # 6. Unsupported check type raises ValueError
    with pytest.raises(ValueError, match="Unsupported check_type"):
        verify_finding_controls(local_test_server, "destructive_exploit", allowed_targets=allow)


def test_attack_path_chaining_identifies_chains_and_chokepoints():
    findings = [
        {
            "title": "Permissive CORS & Missing CSP",
            "description": "Wildcard CORS and missing Content-Security-Policy.",
            "severity": "MEDIUM",
            "confirmed": True,
        },
        {
            "title": "Session cookie missing HttpOnly flag",
            "description": "Insecure cookie attribute allows script access.",
            "severity": "MEDIUM",
            "confirmed": True,
        },
        {
            "title": "Indirect Prompt Injection in audit logs",
            "description": "Untrusted target content triggers AML.T0051.",
            "severity": "HIGH",
        },
        {
            "title": "Unsafe subprocess call with shell=True",
            "description": "Command injection risk in helper tool.",
            "severity": "HIGH",
        },
    ]

    report = build_attack_paths(findings)
    assert report["total_findings_analyzed"] == 4
    assert report["attack_paths_found"] >= 2
    chain_ids = {c["chain_id"] for c in report["chains"]}
    assert "AP-002" in chain_ids  # Client-side -> Session Hijacking
    assert "AP-006" in chain_ids  # Prompt Injection -> Tool Abuse
    assert all(c["chokepoint_remediation"] for c in report["chains"])
    # Highest risk chain must be sorted first
    assert report["chains"][0]["combined_risk_score"] == report["highest_chain_risk"]


def test_validation_and_attack_paths_api_endpoints(local_test_server, monkeypatch):
    client = TestClient(app_main.app)

    # Unauthenticated request rejected
    unauth = client.post(
        "/api/redteam/validate",
        json={"target": local_test_server, "check_type": "missing_security_headers"},
    )
    assert unauth.status_code == 401

    app_main.app.dependency_overrides[app_main.require_auth] = lambda: {
        "username": "redteam-admin",
        "role": "admin",
    }
    monkeypatch.setattr(app_main, "log_auth_event", lambda *args, **kwargs: None)

    try:
        # 1. Blocked out-of-scope target -> 403 Forbidden
        blocked = client.post(
            "/api/redteam/validate",
            json={
                "target": "http://169.254.169.254/latest/meta-data/",
                "check_type": "missing_security_headers",
                "allowed_targets": ["127.0.0.1"],
            },
        )
        assert blocked.status_code == 403

        # 2. Invalid check_type -> 400 Bad Request
        bad = client.post(
            "/api/redteam/validate",
            json={
                "target": local_test_server,
                "check_type": "invalid_check",
                "allowed_targets": ["127.0.0.1"],
            },
        )
        assert bad.status_code == 400

        # 3. Authorized local target -> 200 OK
        ok = client.post(
            "/api/redteam/validate",
            json={
                "target": local_test_server,
                "check_type": "cors_misconfiguration",
                "allowed_targets": ["127.0.0.1"],
            },
        )
        assert ok.status_code == 200
        assert ok.json()["status"] == "CONFIRMED"

        # 4. Attack paths analysis endpoint -> 200 OK
        ap_resp = client.post(
            "/api/redteam/attack-paths",
            json={
                "findings": [
                    {
                        "title": "Exposed OpenAPI / Swagger docs",
                        "description": "Publicly accessible swagger endpoint.",
                        "severity": "LOW",
                    },
                    {
                        "title": "SQL Injection in /api/users",
                        "description": "CWE-89 SQLi allows arbitrary DB queries.",
                        "severity": "HIGH",
                        "confirmed": True,
                    },
                ]
            },
        )
        assert ap_resp.status_code == 200
        ap_data = ap_resp.json()
        assert ap_data["attack_paths_found"] == 1
        assert ap_data["chains"][0]["chain_id"] == "AP-003"
        assert validation_chaining_agent.name == "ValidationChainingAgent"
    finally:
        app_main.app.dependency_overrides.clear()
